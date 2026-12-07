import { lstat, mkdir, mkdtemp, open, readFile, rename, rm } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { ensure, hex } from '../contract.js';
import { canonical, sha256 } from '../trust/signatures.js';
import { maxRangeBytes } from './leases.js';

async function fileExists(file) {
  try {
    return await lstat(file);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

async function verifiedFile(path, item) {
  const stat = await fileExists(path);
  return stat?.isFile() && stat.size === item.size && sha256(await readFile(path)) === item.digest;
}

export function contentSet(manifest) {
  return [...new Map(manifest.body.items.map(item => [item.digest, item])).values()];
}

export async function checkPackage(directory, manifest) {
  const record = join(directory, 'manifest.json');
  const encoded = canonical(manifest);
  const stat = await fileExists(record);
  if (!stat?.isFile() || stat.size !== Buffer.byteLength(encoded) ||
      await readFile(record, 'utf8') !== encoded) {
    return false;
  }
  for (const item of contentSet(manifest)) {
    if (!await verifiedFile(join(directory, item.digest), item)) return false;
  }
  return true;
}

const sealedIdentity = preset => canonical({
  terminal: preset.terminal, venue: preset.venue, exhibit: preset.exhibit,
  epoch: preset.epoch, manifest: preset.manifest, sealed: preset.sealed
});

export async function checkSealedPackage(directory, preset) {
  const record = join(directory, 'preset.json');
  const saved = JSON.parse(await readFile(record, 'utf8'));
  if (sealedIdentity(saved) !== sealedIdentity(preset)) return false;
  for (const item of saved.sealed.items) {
    const file = join(directory, item.sealedDigest);
    const content = await fileExists(file);
    if (!content?.isFile() || content.size !== item.sealedSize) return false;
    if (sha256(await readFile(file)) !== item.sealedDigest) return false;
  }
  return true;
}

export async function sealedCacheRecord(directory) {
  const file = join(directory, 'preset.json');
  const content = await fileExists(file);
  ensure(content?.isFile() && content.size <= 256_000, 409, 'LOCAL_SEALED_PACKAGE_CORRUPT');
  return JSON.parse(await readFile(file, 'utf8'));
}

async function writeFileSync(file, bytes) {
  const handle = await open(file, 'wx', 0o600);
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function syncDirectory(path) {
  const handle = await open(path, 'r');
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function transferFile(fetchPart, item, path) {
  const file = await open(path, 'wx', 0o600);
  const hash = createHash('sha256');
  try {
    const total = item.sealedSize ?? item.size;
    for (let first = 0; first < total; first += maxRangeBytes) {
      const last = Math.min(total - 1, first + maxRangeBytes - 1);
      const part = await fetchPart(item, first, last);
      ensure(part.length === last - first + 1, 502, 'RELAY_SEGMENT_SIZE');
      hash.update(part);
      let offset = 0;
      while (offset < part.length) {
        const { bytesWritten } = await file.write(part, offset, part.length - offset, first + offset);
        ensure(bytesWritten > 0, 503, 'CACHE_WRITE_FAILED');
        offset += bytesWritten;
      }
    }
    const expected = item.sealedDigest ?? item.digest;
    ensure(hash.digest('hex') === expected, 502, 'LOCAL_DIGEST_MISMATCH', { slot: item.slot });
    await file.sync();
  } finally {
    await file.close();
  }
}

export async function cachePackage(client, root, offer) {
  await mkdir(root, { mode: 0o700, recursive: true });
  const directory = join(root, hex(offer.manifest.digest));
  const existing = await fileExists(directory);
  if (existing) {
    ensure(existing.isDirectory() && await checkPackage(directory, offer.manifest),
      409, 'LOCAL_PACKAGE_CORRUPT');
    await syncDirectory(root);
    return { directory, reused: true };
  }
  const stage = await mkdtemp(join(root, '.incoming-'));
  try {
    for (const item of contentSet(offer.manifest)) {
      await transferFile((entry, first, last) =>
        client.segment(offer.lease, entry, first, last), item, join(stage, item.digest));
    }
    await writeFileSync(join(stage, 'manifest.json'), canonical(offer.manifest));
    await syncDirectory(stage);
    try {
      await rename(stage, directory);
    } catch (error) {
      if (error.code !== 'EEXIST' && error.code !== 'ENOTEMPTY') throw error;
      ensure(await checkPackage(directory, offer.manifest), 409, 'LOCAL_PACKAGE_CORRUPT');
      await syncDirectory(root);
      return { directory, reused: true };
    }
    await syncDirectory(root);
    return { directory, reused: false };
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
}

export async function cacheSealed(client, root, preset) {
  await mkdir(root, { mode: 0o700, recursive: true });
  const directory = join(root, 'sealed', hex(preset.manifest.digest));
  const existing = await fileExists(directory);
  if (existing) {
    ensure(existing.isDirectory() && await checkSealedPackage(directory, preset),
      409, 'LOCAL_SEALED_PACKAGE_CORRUPT');
    await syncDirectory(root);
    return { directory, reused: true };
  }
  await mkdir(join(root, 'sealed'), { mode: 0o700, recursive: true });
  const stage = await mkdtemp(join(root, '.incoming-'));
  try {
    for (const sealed of preset.sealed.items) {
      const slot = preset.manifest.body.items.find(entry => entry.digest === sealed.digest);
      await transferFile((entry, first, last) =>
        client.sealedSegment(preset.preset, entry, first, last),
      { ...sealed, slot: slot.slot }, join(stage, sealed.sealedDigest));
    }
    await writeFileSync(join(stage, 'preset.json'), canonical(preset));
    await syncDirectory(stage);
    try {
      await rename(stage, directory);
    } catch (error) {
      if (error.code !== 'EEXIST' && error.code !== 'ENOTEMPTY') throw error;
      ensure(await checkSealedPackage(directory, preset), 409, 'LOCAL_SEALED_PACKAGE_CORRUPT');
      await syncDirectory(root);
      return { directory, reused: true };
    }
    await syncDirectory(root);
    return { directory, reused: false };
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
}

export async function openSealedPackage(directory, preset, contentKey, exhibit) {
  const { openBytes } = await import('../exhibits/sealing.js');
  const { itemHeader } = await import('../exhibits/sealing.js');
  const verified = [];
  for (const item of contentSet(preset.manifest).map(({ slot, digest, size, format }) => ({
    slot, digest, size, format
  }))) {
    const sealed = await readFile(join(directory, preset.sealed.items.find(
      candidate => candidate.digest === item.digest
    ).sealedDigest));
    const plaintext = openBytes(contentKey, itemHeader(preset.manifest.digest, item.digest), sealed);
    ensure(plaintext.length === item.size && sha256(plaintext) === item.digest,
      409, 'SEALED_CONTENT_MISMATCH', { slot: item.slot });
    verified.push({ ...item, plaintext });
  }
  const { mkdtemp: stageMaker, rename: move, rm: remove } = await import('node:fs/promises');
  const installedRoot = join(directory, '..', '..', 'installed');
  await mkdir(installedRoot, { mode: 0o700, recursive: true });
  const target = join(installedRoot, hex(preset.manifest.digest));
  const existing = await fileExists(target);
  if (existing) {
    const record = await fileExists(join(target, 'manifest.json'));
    if (record?.isFile() && await readFile(join(target, 'manifest.json'), 'utf8') ===
        canonical(preset.manifest)) {
      return { directory: target, reused: true };
    }
    await remove(target, { recursive: true, force: true });
  }
  const stage = await stageMaker(join(installedRoot, '.incoming-'));
  try {
    for (const item of verified) {
      await writeFileSync(join(stage, item.digest), item.plaintext);
    }
    await writeFileSync(join(stage, 'manifest.json'), canonical(preset.manifest));
    await syncDirectory(stage);
    await move(stage, target);
    await syncDirectory(installedRoot);
    return { directory: target, reused: false };
  } finally {
    await remove(stage, { recursive: true, force: true });
  }
}
