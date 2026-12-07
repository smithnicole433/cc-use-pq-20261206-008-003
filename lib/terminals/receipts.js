import { ensure, fields, hex, id, list, number, unique } from '../contract.js';
import { append } from '../trust/ledger.js';
import { canonical, getSigningKey, sha256, verifyDocument } from '../trust/signatures.js';
import { manifestView } from '../exhibits/catalog.js';
import { checkLease, getLease } from './leases.js';
import { screenState, terminalProfile } from './inventory.js';

function receiptBody(body) {
  fields(body, ['schema', 'terminal', 'keyId', 'lease', 'manifest', 'epoch', 'items']);
  number(body.schema, 'schema', 1, 1);
  id(body.terminal, 'terminal');
  id(body.keyId, 'keyId');
  hex(body.lease, 'lease');
  hex(body.manifest, 'manifest');
  number(body.epoch, 'epoch', 1);
  list(body.items, 'items', 1, 24);
  for (const item of body.items) {
    fields(item, ['slot', 'digest']);
    id(item.slot, 'slot');
    hex(item.digest);
  }
  unique(body.items.map(item => item.slot), 'slot');
  return body;
}

function validateInventory(body, offer) {  const expected = new Map(offer.body.items.map(item => [item.slot, item.digest]));
  ensure(body.items.length === expected.size &&
    body.items.every(item => expected.get(item.slot) === item.digest),
  422, 'RECEIPT_INVENTORY_MISMATCH');
}

export function confirmInstallation(store, actor, request, at) {
  fields(request, ['body', 'signature']);
  const body = receiptBody(request.body);
  const terminal = terminalProfile(store, actor.name);
  ensure(body.terminal === terminal.name && body.keyId === terminal.keyId, 403, 'TERMINAL_SIGNER_MISMATCH');
  const lease = getLease(store, terminal.name, body.lease);
  ensure(lease.manifest === body.manifest && lease.epoch === body.epoch, 409, 'RECEIPT_OFFER_MISMATCH');
  const key = getSigningKey(store, body.keyId, 'terminal');
  ensure(key.owner === terminal.name && key.disabled_at === null, 403, 'TERMINAL_KEY_INACTIVE');
  verifyDocument(key.material, 'receipt', body, request.signature);
  const encoded = canonical(body);
  const digest = sha256(encoded);
  const historical = store.one('SELECT id, received_at FROM receipts WHERE lease = ?', lease.lease);
  if (historical) {
    ensure(historical.id === digest, 409, 'RECEIPT_ALREADY_RECORDED');
    return {
      receipt: { digest, acceptedAt: historical.received_at, repeated: true },
      screen: screenState(store, terminal.name, lease.exhibit)
    };
  }
  checkLease(store, lease, at);
  const manifest = manifestView(store, lease.manifest);
  validateInventory(body, manifest);
  const installed = store.one('SELECT epoch, stage FROM installations WHERE terminal = ? AND exhibit = ?',
    terminal.name, lease.exhibit);
  ensure(installed === undefined || installed.epoch <= lease.epoch, 409, 'INSTALLATION_NEWER');
  store.run('INSERT INTO receipts (id, lease, signed_body, signer, signature, received_at) VALUES (?, ?, ?, ?, ?, ?)',
    digest, lease.lease, encoded, key.name, request.signature, at);
  store.run("UPDATE leases SET disposition = 'confirmed' WHERE lease = ?", lease.lease);
  store.run(`INSERT INTO installations
      (terminal, exhibit, stage, epoch, manifest, receipt, preset, grant, confirmed_at)
    VALUES (?, ?, 'installed', ?, ?, ?, NULL, NULL, ?)
    ON CONFLICT(terminal, exhibit) DO UPDATE SET
      stage = excluded.stage, epoch = excluded.epoch, manifest = excluded.manifest,
      receipt = excluded.receipt, preset = NULL, grant = NULL,
      confirmed_at = excluded.confirmed_at`,
  terminal.name, lease.exhibit, lease.epoch, lease.manifest, digest, at);
  append(store, at, 'installation.confirmed', terminal.name, lease.lease, {
    venue: lease.venue, exhibit: lease.exhibit, manifest: lease.manifest, epoch: lease.epoch, receipt: digest
  });
  return {
    receipt: { digest, acceptedAt: at, repeated: false },
    screen: screenState(store, terminal.name, lease.exhibit)
  };
}
