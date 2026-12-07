import { DatabaseSync } from 'node:sqlite';
import { ensure } from './contract.js';

const baseSchema = `
  CREATE TABLE principals (
    name TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    disabled_at INTEGER
  ) STRICT;

  CREATE TABLE signing_keys (
    name TEXT PRIMARY KEY,
    purpose TEXT NOT NULL CHECK(purpose IN ('exhibit', 'terminal')),
    owner TEXT NOT NULL REFERENCES principals(name),
    material TEXT NOT NULL UNIQUE,
    registered_at INTEGER NOT NULL,
    disabled_at INTEGER
  ) STRICT;

  CREATE TABLE artifacts (
    digest TEXT PRIMARY KEY,
    size INTEGER NOT NULL CHECK(size > 0),
    bytes BLOB NOT NULL,
    uploaded_by TEXT NOT NULL REFERENCES principals(name),
    uploaded_at INTEGER NOT NULL,
    CHECK(length(bytes) = size)
  ) STRICT;

  CREATE TABLE exhibits (
    name TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    created_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE channels (
    venue TEXT NOT NULL,
    exhibit TEXT NOT NULL REFERENCES exhibits(name),
    epoch INTEGER NOT NULL DEFAULT 0,
    active_digest TEXT REFERENCES manifests(digest),
    PRIMARY KEY(venue, exhibit)
  ) STRICT;

  CREATE TABLE manifests (
    digest TEXT PRIMARY KEY,
    exhibit TEXT NOT NULL REFERENCES exhibits(name),
    serial INTEGER NOT NULL CHECK(serial > 0),
    signed_body TEXT NOT NULL,
    signer TEXT NOT NULL REFERENCES signing_keys(name),
    signature TEXT NOT NULL,
    curator TEXT NOT NULL REFERENCES principals(name),
    submitted_at INTEGER NOT NULL,
    UNIQUE(exhibit, serial)
  ) STRICT;

  CREATE TABLE manifest_items (
    manifest TEXT NOT NULL REFERENCES manifests(digest),
    slot TEXT NOT NULL,
    digest TEXT NOT NULL REFERENCES artifacts(digest),
    format TEXT NOT NULL,
    PRIMARY KEY(manifest, slot)
  ) STRICT;

  CREATE TABLE decisions (
    manifest TEXT PRIMARY KEY REFERENCES manifests(digest),
    reviewer TEXT NOT NULL REFERENCES principals(name),
    decision TEXT NOT NULL CHECK(decision IN ('approved', 'rejected')),
    reason TEXT NOT NULL,
    decided_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE promotions (
    venue TEXT NOT NULL,
    exhibit TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    manifest TEXT NOT NULL REFERENCES manifests(digest),
    publisher TEXT NOT NULL REFERENCES principals(name),
    promoted_at INTEGER NOT NULL,
    PRIMARY KEY(venue, exhibit, epoch),
    UNIQUE(venue, exhibit, manifest),
    FOREIGN KEY(venue, exhibit) REFERENCES channels(venue, exhibit)
  ) STRICT;

  CREATE TABLE withdrawals (
    manifest TEXT PRIMARY KEY REFERENCES manifests(digest),
    guardian TEXT NOT NULL REFERENCES principals(name),
    reason TEXT NOT NULL,
    withdrawn_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE terminals (
    name TEXT PRIMARY KEY REFERENCES principals(name),
    venue TEXT NOT NULL,
    signer TEXT NOT NULL UNIQUE REFERENCES signing_keys(name),
    formats TEXT NOT NULL,
    capacity INTEGER NOT NULL CHECK(capacity > 0),
    enrolled_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE leases (
    lease TEXT PRIMARY KEY,
    terminal TEXT NOT NULL REFERENCES terminals(name),
    venue TEXT NOT NULL,
    exhibit TEXT NOT NULL,
    manifest TEXT NOT NULL REFERENCES manifests(digest),
    epoch INTEGER NOT NULL,
    opened_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    disposition TEXT NOT NULL CHECK(disposition IN ('open', 'confirmed', 'cancelled')),
    reason TEXT,
    FOREIGN KEY(venue, exhibit) REFERENCES channels(venue, exhibit)
  ) STRICT;

  CREATE UNIQUE INDEX live_offer ON leases(terminal, exhibit) WHERE disposition = 'open';
  CREATE INDEX leases_manifest ON leases(manifest, disposition);

  CREATE TABLE receipts (
    lease TEXT PRIMARY KEY REFERENCES leases(lease),
    digest TEXT NOT NULL UNIQUE,
    signed_body TEXT NOT NULL,
    signer TEXT NOT NULL REFERENCES signing_keys(name),
    signature TEXT NOT NULL,
    received_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE installations (
    terminal TEXT NOT NULL REFERENCES terminals(name),
    exhibit TEXT NOT NULL REFERENCES exhibits(name),
    lease TEXT NOT NULL REFERENCES receipts(lease),
    epoch INTEGER NOT NULL,
    manifest TEXT NOT NULL REFERENCES manifests(digest),
    PRIMARY KEY(terminal, exhibit)
  ) STRICT;

  CREATE TABLE ledger (
    seq INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    actor TEXT NOT NULL,
    subject TEXT NOT NULL,
    details TEXT NOT NULL,
    previous TEXT NOT NULL,
    digest TEXT NOT NULL UNIQUE
  ) STRICT;

  PRAGMA user_version = 1;
`;

const upgrade = `
  ALTER TABLE channels ADD COLUMN show_at INTEGER;
  ALTER TABLE channels ADD COLUMN show_revision INTEGER NOT NULL DEFAULT 0;

  CREATE TABLE sealed_packages (
    manifest TEXT PRIMARY KEY REFERENCES manifests(digest),
    envelope TEXT NOT NULL,
    content_key BLOB NOT NULL CHECK(length(content_key) = 32),
    sealed_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE sealed_items (
    manifest TEXT NOT NULL REFERENCES sealed_packages(manifest),
    digest TEXT NOT NULL REFERENCES artifacts(digest),
    sealed_digest TEXT NOT NULL UNIQUE,
    sealed_size INTEGER NOT NULL CHECK(sealed_size > 0),
    sealed_bytes BLOB NOT NULL,
    PRIMARY KEY(manifest, digest),
    CHECK(length(sealed_bytes) = sealed_size)
  ) STRICT;

  CREATE TABLE presets (
    preset TEXT PRIMARY KEY,
    terminal TEXT NOT NULL REFERENCES terminals(name),
    venue TEXT NOT NULL,
    exhibit TEXT NOT NULL,
    manifest TEXT NOT NULL REFERENCES manifests(digest),
    epoch INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(terminal, manifest, epoch),
    FOREIGN KEY(venue, exhibit) REFERENCES channels(venue, exhibit)
  ) STRICT;

  CREATE TABLE preset_confirmations (
    preset TEXT PRIMARY KEY REFERENCES presets(preset),
    terminal TEXT NOT NULL REFERENCES terminals(name),
    digest TEXT NOT NULL UNIQUE,
    signed_body TEXT NOT NULL,
    signer TEXT NOT NULL REFERENCES signing_keys(name),
    signature TEXT NOT NULL,
    received_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE unseals (
    grant TEXT PRIMARY KEY,
    preset TEXT NOT NULL REFERENCES presets(preset),
    terminal TEXT NOT NULL REFERENCES terminals(name),
    venue TEXT NOT NULL,
    exhibit TEXT NOT NULL,
    manifest TEXT NOT NULL REFERENCES manifests(digest),
    epoch INTEGER NOT NULL,
    show_at INTEGER NOT NULL,
    show_revision INTEGER NOT NULL,
    key_id TEXT NOT NULL REFERENCES signing_keys(name),
    public_key TEXT NOT NULL,
    ephemeral_key TEXT NOT NULL,
    wrapped_key TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    revoked_at INTEGER,
    revoke_reason TEXT,
    FOREIGN KEY(venue, exhibit) REFERENCES channels(venue, exhibit)
  ) STRICT;

  CREATE INDEX unseals_terminal ON unseals(terminal, exhibit);
  CREATE INDEX unseals_preset ON unseals(preset);

  CREATE TABLE receipts_next (
    id TEXT PRIMARY KEY,
    lease TEXT UNIQUE REFERENCES leases(lease),
    unseal TEXT UNIQUE REFERENCES unseals(grant),
    signed_body TEXT NOT NULL,
    signer TEXT NOT NULL REFERENCES signing_keys(name),
    signature TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    CHECK((lease IS NULL) <> (unseal IS NULL))
  ) STRICT;

  CREATE TABLE installations_next (
    terminal TEXT NOT NULL REFERENCES terminals(name),
    exhibit TEXT NOT NULL REFERENCES exhibits(name),
    stage TEXT NOT NULL CHECK(stage IN ('sealed', 'installed')),
    epoch INTEGER NOT NULL,
    manifest TEXT NOT NULL REFERENCES manifests(digest),
    receipt TEXT REFERENCES receipts_next(id),
    preset TEXT REFERENCES presets(preset),
    grant TEXT REFERENCES unseals(grant),
    confirmed_at INTEGER NOT NULL,
    PRIMARY KEY(terminal, exhibit)
  ) STRICT;

  INSERT INTO receipts_next (id, lease, unseal, signed_body, signer, signature, received_at)
    SELECT digest, lease, NULL, signed_body, signer, signature, received_at FROM receipts;

  INSERT INTO installations_next (terminal, exhibit, stage, epoch, manifest, receipt,
      preset, grant, confirmed_at)
    SELECT i.terminal, i.exhibit, 'installed', i.epoch, i.manifest, r.id, NULL, NULL, r.received_at
    FROM installations i JOIN receipts_next r ON r.lease = i.lease;

  DROP TABLE installations;
  DROP TABLE receipts;
  ALTER TABLE receipts_next RENAME TO receipts;
  ALTER TABLE installations_next RENAME TO installations;

  PRAGMA user_version = 2;
`;

export function openStore(location) {
  const db = new DatabaseSync(location);
  try {
    db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
    db.exec('BEGIN IMMEDIATE');
    const { user_version: version } = db.prepare('PRAGMA user_version').get();
    ensure(version === 0 || version === 1 || version === 2, 500, 'UNSUPPORTED_DB_VERSION');
    if (version === 0) db.exec(baseSchema);
    if (version === 0 || version === 1) db.exec(upgrade);
    db.exec('COMMIT');
  } catch (error) {
    db.close();
    throw error;
  }
  let inTransaction = false;
  return {
    one(sql, ...args) {
      return db.prepare(sql).get(...args);
    },
    all(sql, ...args) {
      return db.prepare(sql).all(...args);
    },
    run(sql, ...args) {
      return db.prepare(sql).run(...args);
    },
    transaction(callback) {
      ensure(!inTransaction, 500, 'NESTED_TRANSACTION');
      db.exec('BEGIN IMMEDIATE');
      inTransaction = true;
      try {
        const result = callback();
        ensure(typeof result?.then !== 'function', 500, 'ASYNC_TRANSACTION');
        db.exec('COMMIT');
        return result;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      } finally {
        inTransaction = false;
      }
    },
    close() {
      db.close();
    }
  };
}
