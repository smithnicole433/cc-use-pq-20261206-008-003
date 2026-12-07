import { randomBytes } from 'node:crypto';
import { ensure, fields, found, hex, id, list, number, text, unique } from '../contract.js';
import { append } from '../trust/ledger.js';
import { canonical, getSigningKey, sha256, verifyDocument } from '../trust/signatures.js';
import { edPublicDer, wrapForTerminal } from '../trust/agreement.js';
import { eligibleManifest, manifestView } from './catalog.js';
import { channelRecord } from './channels.js';
import { verifiedBytes } from './content.js';
import { itemHeader, newContentKey, sealBytes } from './sealing.js';
import { maxRangeBytes } from '../terminals/leases.js';
import { checkCompatibility, checkSealedCompatibility, screenState, terminalProfile }
  from '../terminals/inventory.js';
export function manifestEnvelope(view) {
  return { digest: view.digest, body: view.body, signature: view.signature };
}

function uniqueContent(view) {
  return [...new Map(view.body.items.map(item => [item.digest, item])).values()];
}

export function sealedPackage(store, manifest) {
  const row = found(store.one('SELECT * FROM sealed_packages WHERE manifest = ?', manifest),
    'SEAL_REQUIRED', 409);
  const items = store.all(`SELECT digest, sealed_digest, sealed_size FROM sealed_items
    WHERE manifest = ? ORDER BY rowid`, manifest);
  return {
    manifest: row.manifest,
    sealedAt: row.sealed_at,
    items: items.map(item => ({
      digest: item.digest,
      sealedDigest: item.sealed_digest,
      sealedSize: item.sealed_size
    }))
  };
}

export function sealManifest(store, actor, requested, at) {
  const view = eligibleManifest(store, requested);
  const existing = store.one('SELECT manifest, sealed_at FROM sealed_packages WHERE manifest = ?',
    view.digest);
  if (existing) return { ...sealedPackage(store, view.digest), repeated: true };
  const contentKey = newContentKey();
  store.run(`INSERT INTO sealed_packages (manifest, envelope, content_key, sealed_at)
    VALUES (?, ?, ?, ?)`, view.digest, canonical(manifestEnvelope(view)), contentKey, at);
  for (const item of uniqueContent(view)) {
    const sealed = sealBytes(contentKey, itemHeader(view.digest, item.digest),
      verifiedBytes(store, item.digest));
    store.run(`INSERT INTO sealed_items
      (manifest, digest, sealed_digest, sealed_size, sealed_bytes) VALUES (?, ?, ?, ?, ?)`,
    view.digest, item.digest, sha256(sealed), sealed.length, sealed);
  }
  append(store, at, 'manifest.sealed', actor.name, view.digest, {
    exhibit: view.body.exhibit, serial: view.body.serial, items: uniqueContent(view).length
  });
  return { ...sealedPackage(store, view.digest), repeated: false };
}

function presetRow(store, preset, terminal) {
  return found(store.one('SELECT * FROM presets WHERE preset = ? AND terminal = ?',
    hex(preset, 'preset'), terminal), 'PRESET_UNKNOWN');
}

function presetView(store, row) {
  const channel = channelRecord(store, row.venue, row.exhibit);
  return {
    preset: row.preset,
    terminal: row.terminal,
    venue: row.venue,
    exhibit: row.exhibit,
    epoch: row.epoch,
    createdAt: row.created_at,
    showAt: channel.showAt,
    showRevision: channel.showRevision,
    manifest: manifestEnvelope(manifestView(store, row.manifest)),
    sealed: sealedPackage(store, row.manifest)
  };
}

export function claimPreset(store, actor, exhibitName, at) {
  const profile = terminalProfile(store, actor.name);
  const exhibit = id(exhibitName, 'exhibit');
  const channel = channelRecord(store, profile.venue, exhibit);
  ensure(channel.manifest !== null, 409, 'CHANNEL_EMPTY');
  const view = eligibleManifest(store, channel.manifest);
  sealedPackage(store, view.digest);
  const existing = store.one('SELECT * FROM presets WHERE terminal = ? AND manifest = ? AND epoch = ?',
    profile.name, view.digest, channel.epoch);
  if (existing) {
    checkSealedCompatibility(profile, sealedPackage(store, view.digest));
    return { ...presetView(store, existing), repeated: true };
  }
  checkCompatibility(profile, view.body.items);
  checkSealedCompatibility(profile, sealedPackage(store, view.digest));
  const preset = randomBytes(32).toString('hex');
  store.run(`INSERT INTO presets (preset, terminal, venue, exhibit, manifest, epoch, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)`,
  preset, profile.name, profile.venue, exhibit, view.digest, channel.epoch, at);
  append(store, at, 'preset.claimed', actor.name, preset, {
    venue: profile.venue, exhibit, manifest: view.digest, epoch: channel.epoch
  });
  return { ...presetView(store, presetRow(store, preset, profile.name)), repeated: false };
}

export function getPreset(store, actor, preset) {
  const profile = terminalProfile(store, actor.name);
  return presetView(store, presetRow(store, preset, profile.name));
}

export function findPreset(store, actor, exhibitName) {
  const profile = terminalProfile(store, actor.name);
  const row = found(store.one(`SELECT p.* FROM presets p
    JOIN channels c ON c.venue = p.venue AND c.exhibit = p.exhibit
    WHERE p.terminal = ? AND p.exhibit = ? AND p.manifest = c.active_digest AND p.epoch = c.epoch
    ORDER BY p.rowid DESC LIMIT 1`, profile.name, id(exhibitName, 'exhibit')), 'PRESET_UNKNOWN');
  return presetView(store, row);
}

function livePreset(store, row) {
  const channel = channelRecord(store, row.venue, row.exhibit);
  ensure(channel.epoch === row.epoch && channel.manifest === row.manifest,
    410, 'PRESET_FENCED', { epoch: channel.epoch, manifest: channel.manifest });
  eligibleManifest(store, row.manifest);
  return { row, channel };
}

function boundedRange(range, size) {
  ensure(typeof range === 'string', 400, 'RANGE_REQUIRED');
  const match = /^bytes=(0|[1-9]\d{0,7})-(0|[1-9]\d{0,7})$/.exec(range);
  ensure(match !== null, 416, 'INVALID_RANGE', { size, maxRangeBytes });
  const first = Number(match[1]);
  const last = Number(match[2]);
  ensure(first <= last && last < size && last - first + 1 <= maxRangeBytes,
    416, 'INVALID_RANGE', { size, maxRangeBytes });
  return { first, last };
}

export function readSealedSegment(store, actor, preset, slotName, headers) {
  const profile = terminalProfile(store, actor.name);
  const { row } = livePreset(store, presetRow(store, preset, profile.name));
  const slot = found(store.one('SELECT * FROM manifest_items WHERE manifest = ? AND slot = ?',
    row.manifest, id(slotName, 'slot')), 'SLOT_UNKNOWN');
  const sealed = found(store.one('SELECT * FROM sealed_items WHERE manifest = ? AND digest = ?',
    row.manifest, slot.digest), 'SEAL_REQUIRED');
  ensure(headers.ifMatch === '"' + sealed.sealed_digest + '"', 412, 'CONTENT_PIN_REQUIRED');
  const bytes = Buffer.from(sealed.sealed_bytes);
  ensure(bytes.length === sealed.sealed_size && sha256(bytes) === sealed.sealed_digest,
    503, 'SEALED_ITEM_CORRUPT');
  const { first, last } = boundedRange(headers.range, bytes.length);
  return {
    body: bytes.subarray(first, last + 1),
    digest: sealed.sealed_digest,
    first, last,
    size: bytes.length
  };
}

function presetReceiptBody(body) {
  fields(body, ['schema', 'terminal', 'keyId', 'preset', 'manifest', 'epoch', 'items']);
  number(body.schema, 'schema', 2, 2);
  id(body.terminal, 'terminal');
  id(body.keyId, 'keyId');
  hex(body.preset, 'preset');
  hex(body.manifest, 'manifest');
  number(body.epoch, 'epoch', 1);
  list(body.items, 'items', 1, 24);
  for (const item of body.items) {
    fields(item, ['slot', 'digest', 'sealedDigest']);
    id(item.slot, 'slot');
    hex(item.digest);
    hex(item.sealedDigest, 'sealedDigest');
  }
  unique(body.items.map(item => item.slot), 'slot');
  return body;
}

function validateSealedInventory(store, body, row) {
  const slots = store.all('SELECT slot, digest FROM manifest_items WHERE manifest = ?', row.manifest);
  const sealed = new Map(store.all('SELECT digest, sealed_digest FROM sealed_items WHERE manifest = ?',
    row.manifest).map(item => [item.digest, item.sealed_digest]));
  ensure(body.items.length === slots.length && body.items.every(item => {
    const slot = slots.find(candidate => candidate.slot === item.slot);
    return slot && slot.digest === item.digest && sealed.get(item.digest) === item.sealedDigest;
  }), 422, 'PRESET_INVENTORY_MISMATCH');
}

export function confirmPreset(store, actor, request, at) {
  fields(request, ['body', 'signature']);
  const body = presetReceiptBody(request.body);
  const profile = terminalProfile(store, actor.name);
  ensure(body.terminal === profile.name && body.keyId === profile.keyId, 403, 'TERMINAL_SIGNER_MISMATCH');
  const { row } = livePreset(store, presetRow(store, body.preset, profile.name));
  ensure(row.manifest === body.manifest && row.epoch === body.epoch, 409, 'RECEIPT_OFFER_MISMATCH');
  const key = getSigningKey(store, body.keyId, 'terminal');
  ensure(key.owner === profile.name && key.disabled_at === null, 403, 'TERMINAL_KEY_INACTIVE');
  verifyDocument(key.material, 'preset', body, request.signature);
  const encoded = canonical(body);
  const digest = sha256(encoded);
  const historical = store.one('SELECT digest, received_at FROM preset_confirmations WHERE preset = ?',
    row.preset);
  if (historical) {
    ensure(historical.digest === digest, 409, 'CONFIRMATION_ALREADY_RECORDED');
    return {
      confirmation: { digest, acceptedAt: historical.received_at, repeated: true },
      screen: screenState(store, profile.name, row.exhibit)
    };
  }
  validateSealedInventory(store, body, row);
  const installed = store.one('SELECT stage, epoch FROM installations WHERE terminal = ? AND exhibit = ?',
    profile.name, row.exhibit);
  ensure(!installed || installed.stage === 'sealed' || installed.epoch < row.epoch,
    409, 'INSTALLATION_NEWER');
  store.run(`INSERT INTO preset_confirmations (preset, terminal, digest, signed_body, signer, signature, received_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)`,
  row.preset, profile.name, digest, encoded, key.name, request.signature, at);
  store.run(`INSERT INTO installations (terminal, exhibit, stage, epoch, manifest, receipt, preset, grant, confirmed_at)
    VALUES (?, ?, 'sealed', ?, ?, NULL, ?, NULL, ?)
    ON CONFLICT(terminal, exhibit) DO UPDATE SET
      stage = excluded.stage, epoch = excluded.epoch, manifest = excluded.manifest,
      preset = excluded.preset, grant = NULL, confirmed_at = excluded.confirmed_at`,
  profile.name, row.exhibit, row.epoch, row.manifest, row.preset, at);
  append(store, at, 'preset.confirmed', profile.name, row.preset, {
    venue: row.venue, exhibit: row.exhibit, manifest: row.manifest, epoch: row.epoch, digest
  });
  return {
    confirmation: { digest, acceptedAt: at, repeated: false },
    screen: screenState(store, profile.name, row.exhibit)
  };
}

function unsealView(store, row) {
  return {
    grant: row.grant,
    preset: row.preset,
    terminal: row.terminal,
    venue: row.venue,
    exhibit: row.exhibit,
    epoch: row.epoch,
    showAt: row.show_at,
    showRevision: row.show_revision,
    keyId: row.key_id,
    publicKey: row.public_key,
    ephemeralKey: row.ephemeral_key,
    wrappedKey: row.wrapped_key,
    issuedAt: row.issued_at,
    revokedAt: row.revoked_at,
    revokedReason: row.revoke_reason,
    manifest: manifestEnvelope(manifestView(store, row.manifest))
  };
}

export function getUnseal(store, actor, grantId) {
  const profile = terminalProfile(store, actor.name);
  const row = found(store.one('SELECT * FROM unseals WHERE grant = ? AND terminal = ?',
    hex(grantId, 'grant'), profile.name), 'UNSEAL_UNKNOWN');
  return unsealView(store, row);
}

export function issueUnseal(store, actor, input, at) {
  fields(input, ['preset']);
  const profile = terminalProfile(store, actor.name);
  const { row, channel } = livePreset(store, presetRow(store, input.preset, profile.name));
  ensure(channel.showAt !== null, 409, 'SHOW_UNSCHEDULED');
  ensure(at >= channel.showAt, 409, 'SHOW_NOT_STARTED', { showAt: channel.showAt });
  ensure(store.one('SELECT 1 FROM preset_confirmations WHERE preset = ?', row.preset) !== undefined,
    409, 'PRESET_UNCONFIRMED');
  const key = getSigningKey(store, profile.keyId, 'terminal');
  ensure(key.owner === profile.name && key.disabled_at === null, 403, 'TERMINAL_KEY_INACTIVE');
  const sealed = store.one('SELECT content_key FROM sealed_packages WHERE manifest = ?', row.manifest);
  const existing = store.one(`SELECT * FROM unseals
    WHERE preset = ? AND show_at = ? AND show_revision = ?`,
  row.preset, channel.showAt, channel.showRevision);
  if (existing) {
    ensure(existing.revoked_at === null, 409, 'UNSEAL_REVOKED', { grant: existing.grant });
    return { ...unsealView(store, existing), repeated: true };
  }
  const grant = randomBytes(32).toString('hex');
  const wrapped = wrapForTerminal(Buffer.from(sealed.content_key), edPublicDer(key.material));
  store.run(`INSERT INTO unseals
    (grant, preset, terminal, venue, exhibit, manifest, epoch, show_at, show_revision,
      key_id, public_key, ephemeral_key, wrapped_key, issued_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  grant, row.preset, profile.name, row.venue, row.exhibit, row.manifest, row.epoch,
  channel.showAt, channel.showRevision, key.name, key.material,
  wrapped.ephemeralKey, wrapped.wrappedKey, at);
  append(store, at, 'unseal.issued', profile.name, grant, {
    venue: row.venue, exhibit: row.exhibit, manifest: row.manifest, epoch: row.epoch,
    showAt: channel.showAt, showRevision: channel.showRevision, publicKey: key.material
  });
  return { ...unsealView(store, found(store.one('SELECT * FROM unseals WHERE grant = ?', grant),
    'UNSEAL_UNKNOWN')), repeated: false };
}

export function revokeUnseal(store, actor, grantId, input, at) {
  fields(input, ['reason']);
  const reason = text(input.reason, 'reason');
  const row = found(store.one('SELECT * FROM unseals WHERE grant = ?', hex(grantId, 'grant')),
    'UNSEAL_UNKNOWN');
  if (row.revoked_at !== null) {
    ensure(row.revoke_reason === reason, 409, 'UNSEAL_REVOKE_FINAL');
    return { grant: row.grant, revokedAt: row.revoked_at, reason, repeated: true };
  }
  store.run('UPDATE unseals SET revoked_at = ?, revoke_reason = ? WHERE grant = ?',
    at, reason, row.grant);
  append(store, at, 'unseal.revoked', actor.name, row.grant, {
    terminal: row.terminal, venue: row.venue, exhibit: row.exhibit, manifest: row.manifest, reason
  });
  return { grant: row.grant, revokedAt: at, reason, repeated: false };
}

export function unsealReceiptBody(body) {
  fields(body, ['schema', 'terminal', 'keyId', 'grant', 'manifest', 'epoch', 'showAt',
    'showRevision', 'items']);
  number(body.schema, 'schema', 2, 2);
  id(body.terminal, 'terminal');
  id(body.keyId, 'keyId');
  hex(body.grant, 'grant');
  hex(body.manifest, 'manifest');
  number(body.epoch, 'epoch', 1);
  number(body.showAt, 'showAt');
  number(body.showRevision, 'showRevision', 1);
  list(body.items, 'items', 1, 24);
  for (const item of body.items) {
    fields(item, ['slot', 'digest']);
    id(item.slot, 'slot');
    hex(item.digest);
  }
  unique(body.items.map(item => item.slot), 'slot');
  return body;
}

export function confirmUnsealed(store, actor, request, at) {
  fields(request, ['body', 'signature']);
  const body = unsealReceiptBody(request.body);
  const profile = terminalProfile(store, actor.name);
  ensure(body.terminal === profile.name && body.keyId === profile.keyId, 403, 'TERMINAL_SIGNER_MISMATCH');
  const grant = found(store.one('SELECT * FROM unseals WHERE grant = ? AND terminal = ?',
    body.grant, profile.name), 'UNSEAL_UNKNOWN');
  ensure(grant.manifest === body.manifest && grant.epoch === body.epoch &&
    grant.show_at === body.showAt && grant.show_revision === body.showRevision,
  409, 'RECEIPT_OFFER_MISMATCH');
  const key = getSigningKey(store, body.keyId, 'terminal');
  ensure(key.owner === profile.name && key.disabled_at === null, 403, 'TERMINAL_KEY_INACTIVE');
  verifyDocument(key.material, 'unseal', body, request.signature);
  const encoded = canonical(body);
  const digest = sha256(encoded);
  const historical = store.one('SELECT id, received_at FROM receipts WHERE unseal = ?', grant.grant);
  if (historical) {
    ensure(historical.id === digest, 409, 'RECEIPT_ALREADY_RECORDED');
    return {
      receipt: { digest, acceptedAt: historical.received_at, repeated: true },
      screen: screenState(store, profile.name, grant.exhibit)
    };
  }
  const view = manifestView(store, grant.manifest);
  const expected = new Map(view.body.items.map(item => [item.slot, item.digest]));
  ensure(body.items.length === expected.size &&
    body.items.every(item => expected.get(item.slot) === item.digest),
  422, 'RECEIPT_INVENTORY_MISMATCH');
  const installed = store.one('SELECT stage, epoch FROM installations WHERE terminal = ? AND exhibit = ?',
    profile.name, grant.exhibit);
  ensure(!installed || installed.epoch <= grant.epoch, 409, 'INSTALLATION_NEWER');
  store.run(`INSERT INTO receipts (id, unseal, signed_body, signer, signature, received_at)
    VALUES (?, ?, ?, ?, ?, ?)`, digest, grant.grant, encoded, key.name, request.signature, at);
  store.run(`INSERT INTO installations (terminal, exhibit, stage, epoch, manifest, receipt, preset, grant, confirmed_at)
    VALUES (?, ?, 'installed', ?, ?, ?, ?, ?, ?)
    ON CONFLICT(terminal, exhibit) DO UPDATE SET
      stage = excluded.stage, epoch = excluded.epoch, manifest = excluded.manifest,
      receipt = excluded.receipt, preset = excluded.preset, grant = excluded.grant,
      confirmed_at = excluded.confirmed_at`,
  profile.name, grant.exhibit, grant.epoch, grant.manifest, digest, grant.preset, grant.grant, at);
  append(store, at, 'installation.confirmed', profile.name, grant.grant, {
    venue: grant.venue, exhibit: grant.exhibit, manifest: grant.manifest,
    epoch: grant.epoch, receipt: digest, via: 'unseal'
  });
  return {
    receipt: { digest, acceptedAt: at, repeated: false },
    screen: screenState(store, profile.name, grant.exhibit)
  };
}

export function presetHistory(store, terminal, exhibit = null) {
  const profile = terminalProfile(store, terminal);
  const rows = exhibit === null
    ? store.all('SELECT * FROM presets WHERE terminal = ? ORDER BY created_at, rowid', profile.name)
    : store.all(`SELECT * FROM presets WHERE terminal = ? AND exhibit = ?
      ORDER BY created_at, rowid`, profile.name, id(exhibit, 'exhibit'));
  return rows.map(row => ({
    preset: row.preset, venue: row.venue, exhibit: row.exhibit,
    manifest: row.manifest, epoch: row.epoch, createdAt: row.created_at
  }));
}

export function unsealHistory(store, terminal, exhibit = null) {
  const profile = terminalProfile(store, terminal);
  const rows = exhibit === null
    ? store.all('SELECT * FROM unseals WHERE terminal = ? ORDER BY issued_at, rowid', profile.name)
    : store.all(`SELECT * FROM unseals WHERE terminal = ? AND exhibit = ?
      ORDER BY issued_at, rowid`, profile.name, id(exhibit, 'exhibit'));
  return rows.map(row => ({
    grant: row.grant, preset: row.preset, exhibit: row.exhibit, manifest: row.manifest,
    epoch: row.epoch, showAt: row.show_at, showRevision: row.show_revision,
    issuedAt: row.issued_at, revokedAt: row.revoked_at, revokedReason: row.revoke_reason
  }));
}

export function preparationState(store, terminal, exhibit) {
  const screen = screenState(store, terminal, exhibit);
  return {
    ...screen,
    preparation: {
      stage: screen.installed?.stage ?? 'none',
      presets: presetHistory(store, terminal, exhibit),
      unseals: unsealHistory(store, terminal, exhibit),
      confirmed: screen.installed?.stage === 'sealed' ||
        (screen.installed?.stage === 'installed' && screen.installed.preset !== null)
    }
  };
}
