import { createPrivateKey } from 'node:crypto';
import { join } from 'node:path';
import { ensure, fields, hex, id, number } from '../contract.js';
import { parseManifest } from '../exhibits/catalog.js';
import { canonical, sha256, signDocument, verifyDocument } from '../trust/signatures.js';
import { unwrapForTerminal } from '../trust/agreement.js';
import {
  cachePackage, cacheSealed, checkPackage, checkSealedPackage, openSealedPackage,
  sealedCacheRecord
} from './package-cache.js';

export function verifyOffer(offer, terminal, exhibit, trustedKeys, now) {
  ensure(offer.terminal === terminal && offer.exhibit === exhibit, 502, 'RELAY_OFFER_SCOPE');
  hex(offer.lease, 'lease');
  number(offer.epoch, 'epoch', 1);
  number(offer.expiresAt, 'expiresAt');
  ensure(now < offer.expiresAt, 410, 'LEASE_EXPIRED_LOCALLY');
  return verifyManifest(offer.manifest, exhibit, trustedKeys);
}

function verifyManifest(manifest, exhibit, trustedKeys) {
  fields(manifest, ['digest', 'body', 'signature']);
  const body = parseManifest(manifest.body);
  ensure(body.exhibit === exhibit && sha256(canonical(body)) === hex(manifest.digest),
    502, 'RELAY_MANIFEST_BINDING');
  ensure(trustedKeys.has(body.keyId), 403, 'SIGNER_NOT_PINNED');
  verifyDocument(trustedKeys.get(body.keyId), 'exhibit', body, manifest.signature);
  return manifest;
}

export function signedReceipt(offer, terminal, keyId, privateKey) {
  const body = {
    schema: 1,
    terminal,
    keyId,
    lease: offer.lease,
    manifest: offer.manifest.digest,
    epoch: offer.epoch,
    items: offer.manifest.body.items.map(({ slot, digest }) => ({ slot, digest }))
  };
  return { body, signature: signDocument(privateKey, 'receipt', body) };
}

export function signedPresetReceipt(preset, sealed, terminal, keyId, privateKey) {
  const body = {
    schema: 2,
    terminal,
    keyId,
    preset: preset.preset,
    manifest: preset.manifest.digest,
    epoch: preset.epoch,
    items: sealed
  };
  return { body, signature: signDocument(privateKey, 'preset', body) };
}

export function signedUnsealReceipt(unseal, terminal, keyId, privateKey) {
  const body = {
    schema: 2,
    terminal,
    keyId,
    grant: unseal.grant,
    manifest: unseal.manifest.digest,
    epoch: unseal.epoch,
    showAt: unseal.showAt,
    showRevision: unseal.showRevision,
    items: unseal.manifest.body.items.map(({ slot, digest }) => ({ slot, digest }))
  };
  return { body, signature: signDocument(privateKey, 'unseal', body) };
}

function verifyPreset(preset, terminal, exhibit, trustedKeys) {
  ensure(preset !== null && typeof preset === 'object', 502, 'RELAY_PRESET_MALFORMED');
  for (const field of ['preset', 'terminal', 'venue', 'exhibit', 'epoch', 'showAt',
    'showRevision', 'manifest', 'sealed']) {
    ensure(Object.hasOwn(preset, field), 502, 'RELAY_PRESET_MALFORMED', { field });
  }
  ensure(preset.terminal === terminal && preset.exhibit === exhibit, 502, 'RELAY_PRESET_SCOPE');
  hex(preset.preset, 'preset');
  verifyManifest(preset.manifest, exhibit, trustedKeys);
  number(preset.epoch, 'epoch', 1);
  ensure(preset.sealed !== null && typeof preset.sealed === 'object' &&
    preset.sealed.manifest === preset.manifest.digest, 502, 'RELAY_SEAL_BINDING');
  for (const item of preset.sealed.items) {
    ensure(hex(item.sealedDigest, 'sealedDigest') && item.sealedSize > 0,
      502, 'RELAY_SEAL_BINDING');
  }
  return preset;
}

function verifyUnseal(unseal, terminal, exhibit, preset, trustedKeys) {
  ensure(unseal !== null && typeof unseal === 'object', 502, 'RELAY_UNSEAL_MALFORMED');
  for (const field of ['grant', 'terminal', 'exhibit', 'manifest', 'epoch', 'showAt',
    'showRevision', 'keyId', 'publicKey', 'ephemeralKey', 'wrappedKey']) {
    ensure(Object.hasOwn(unseal, field), 502, 'RELAY_UNSEAL_MALFORMED', { field });
  }
  ensure(unseal.terminal === terminal && unseal.exhibit === exhibit, 502, 'RELAY_UNSEAL_SCOPE');
  hex(unseal.grant, 'grant');
  const manifest = verifyManifest(unseal.manifest, exhibit, trustedKeys);
  ensure(unseal.manifest.digest === preset.manifest.digest && unseal.epoch === preset.epoch &&
    unseal.showAt === preset.showAt && unseal.showRevision === preset.showRevision,
  502, 'RELAY_UNSEAL_BINDING');
  return { ...unseal, manifest };
}


export function terminalAgent({ client, terminal, keyId, privateKey, root, trustedKeys, clock = Date.now }) {
  id(terminal, 'terminal');
  id(keyId, 'keyId');
  ensure(trustedKeys instanceof Map, 422, 'INVALID_TRUST_STORE');
  return {
    async prepare(exhibit) {
      const preset = await client.json('/v1/presets/' + id(exhibit, 'exhibit'), 'POST');
      verifyPreset(preset, terminal, exhibit, trustedKeys);
      const local = await cacheSealed(client, root, preset);
      const sealed = preset.sealed.items.map(item => ({
        slot: preset.manifest.body.items.find(entry => entry.digest === item.digest).slot,
        digest: item.digest,
        sealedDigest: item.sealedDigest
      }));
      const envelope = signedPresetReceipt(preset, sealed, terminal, keyId, privateKey);
      const result = await client.json('/v1/presets/' + preset.preset + '/confirm', 'POST', envelope);
      ensure(result.screen.terminal === terminal && result.screen.exhibit === exhibit &&
        result.screen.installed?.manifest === preset.manifest.digest &&
        result.screen.installed.stage === 'sealed',
      502, 'RELAY_PRESET_BINDING');
      return { ...result, cacheReused: local.reused };
    },
    async unseal(exhibit) {
      const preset = await client.json('/v1/presets/' + id(exhibit, 'exhibit'));
      verifyPreset(preset, terminal, exhibit, trustedKeys);
      const unseal = await client.json('/v1/unseals', 'POST', { preset: preset.preset });
      const checked = verifyUnseal(unseal, terminal, exhibit, preset, trustedKeys);
      const directory = join(root, 'sealed', hex(checked.manifest.digest));
      const stored = await sealedCacheRecord(directory);
      ensure(await checkSealedPackage(directory, stored), 409, 'LOCAL_SEALED_PACKAGE_CORRUPT');
      ensure(stored.preset === preset.preset && stored.manifest.digest === checked.manifest.digest &&
        stored.sealed.manifest === checked.manifest.digest &&
        stored.sealed.items.every(entry =>
          preset.sealed.items.some(item => item.digest === entry.digest &&
            item.sealedDigest === entry.sealedDigest)),
      409, 'LOCAL_SEALED_PACKAGE_CORRUPT');
      const key = unwrapForTerminal(checked.wrappedKey, privateKey.export({
        format: 'der', type: 'pkcs8'
      }), Buffer.from(checked.ephemeralKey, 'base64url'));
      const opened = await openSealedPackage(directory, stored, key, exhibit);
      ensure(await checkPackage(opened.directory, checked.manifest), 409, 'LOCAL_PACKAGE_CORRUPT');
      const envelope = signedUnsealReceipt(checked, terminal, keyId, privateKey);
      const result = await client.json('/v1/receipts', 'POST', envelope);
      ensure(result.screen.terminal === terminal && result.screen.exhibit === exhibit &&
        result.screen.installed?.manifest === checked.manifest.digest &&
        result.screen.installed.stage === 'installed', 502, 'RELAY_INSTALLATION_BINDING');
      return { ...result, packageReused: opened.reused };
    },
    async status(exhibit) {
      const screen = await client.json('/v1/screens/' + id(exhibit, 'exhibit'));
      ensure(screen.terminal === terminal && screen.exhibit === exhibit, 502, 'RELAY_SCREEN_SCOPE');
      return screen;
    },
    async install(exhibit) {
      const offer = await client.json('/v1/offers/' + id(exhibit, 'exhibit'), 'POST');
      verifyOffer(offer, terminal, exhibit, trustedKeys, clock());
      const local = await cachePackage(client, root, offer);
      const result = await client.json('/v1/receipts', 'POST',
        signedReceipt(offer, terminal, keyId, privateKey));
      ensure(result.screen.terminal === terminal && result.screen.exhibit === exhibit &&
        result.screen.installed?.manifest === offer.manifest.digest,
      502, 'RELAY_INSTALLATION_BINDING');
      return { ...result, cacheReused: local.reused };
    },
    async playback(exhibit) {
      const screen = await client.json('/v1/screens/' + id(exhibit, 'exhibit'));
      ensure(screen.terminal === terminal && screen.exhibit === exhibit, 502, 'RELAY_SCREEN_SCOPE');
      if (screen.playback.state !== 'current' && screen.playback.state !== 'update_available') {
        return { screen, playable: null };
      }
      const manifest = hex(screen.playback.manifest);
      const { readFile, lstat } = await import('node:fs/promises');
      const candidates = [join(root, 'installed', manifest), join(root, manifest)];
      for (const directory of candidates) {
        const record = join(directory, 'manifest.json');
        try {
          const stat = await lstat(record);
          ensure(stat.isFile() && stat.size <= 32_768, 409, 'LOCAL_PACKAGE_CORRUPT');
          const cached = verifyManifest(JSON.parse(await readFile(record, 'utf8')), exhibit, trustedKeys);
          ensure(cached.digest === manifest && await checkPackage(directory, cached),
            409, 'LOCAL_PACKAGE_CORRUPT');
          return { screen, playable: directory };
        } catch (error) {
          if (error.code === 'ENOENT' || error.status || error instanceof SyntaxError) continue;
          throw error;
        }
      }
      return { screen, playable: null, reason: 'local_package_unverified' };
    }
  };
}

