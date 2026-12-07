import assert from 'node:assert/strict';
import test from 'node:test';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { signedPresetReceipt } from '../lib/terminals/agent.js';
import { expectError, fixture } from './harness.js';

test('presets deliver only sealed bytes until an exact unseal grant arrives', async t => {
  const f = await fixture(t);
  const screen = await f.enroll();
  const { bytes, item } = await f.content(Buffer.alloc(2049, 42), { slot: 'caption' });
  const release = await f.release(1, [item]);
  await expectError(f.preset(screen), 409, 'SEAL_REQUIRED');
  const sealed = await f.seal(release);
  const claim = await f.preset(screen);
  assert.equal(claim.manifest.digest, release.digest);
  assert.equal(claim.sealed.items.length, 1);
  const prepared = await f.agent(screen).prepare('garden');
  assert.equal(prepared.screen.installed.stage, 'sealed');
  assert.equal(prepared.screen.playback.state, 'sealed');
  assert.equal((await f.monitor(screen)).preparation.stage, 'sealed');
  const directory = join(f.root, screen.name, 'sealed', release.digest);
  assert.deepEqual(await readdir(directory), [sealed.items[0].sealedDigest, 'preset.json'].sort());
  await expectError(f.agent(screen).unseal('garden'), 409, 'SHOW_UNSCHEDULED');
  await expectError(f.unseal(screen, claim.preset), 409, 'SHOW_UNSCHEDULED');
  await f.schedule(1_800_000_000_000 + 600_000);
  await expectError(f.unseal(screen, claim.preset), 409, 'SHOW_NOT_STARTED');
  assert.equal((await f.agent(screen).playback('garden')).playable, null);
  f.advance(600_000);
  const grant = await f.unseal(screen, claim.preset);
  assert.equal(grant.manifest.digest, release.digest);
  const unsealed = await f.agent(screen).unseal('garden');
  assert.equal(unsealed.screen.installed.stage, 'installed');
  assert.equal(unsealed.screen.playback.state, 'current');
  assert.equal(unsealed.screen.playback.grant, grant.grant);
  const playback = await f.agent(screen).playback('garden');
  assert.deepEqual(await readFile(join(playback.playable, item.digest)), bytes);
  assert.equal((await f.monitor(screen)).preparation.stage, 'installed');
});

test('sealed cache is reusable for a replacement terminal without granting the old one playability', async t => {
  const f = await fixture(t);
  const retiring = await f.enroll('retiring');
  const successorKey = await f.enroll('successor');
  const { item } = await f.content(Buffer.alloc(4097, 7), { slot: 'caption' });
  const release = await f.release(1, [item]);
  await f.seal(release);
  const claim = await f.preset(retiring);
  const bytes = await f.downloadSealed(retiring, claim);
  assert.equal(bytes.get(item.digest).length, claim.sealed.items[0].sealedSize);
  await f.request('admin', 'principals/' + retiring.name + '/suspend', 'POST',
    { reason: 'Device replaced before opening' });
  await expectError(f.unseal(retiring, claim.preset), 401, 'CREDENTIAL_INACTIVE');
  const successorClaim = await f.preset(successorKey);
  assert.notEqual(successorClaim.preset, claim.preset);
  assert.equal(successorClaim.manifest.digest, release.digest);
  assert.equal(successorClaim.sealed.items[0].sealedDigest, claim.sealed.items[0].sealedDigest);
  const made = await f.agent(successorKey).prepare('garden');
  assert.equal(made.screen.installed.stage, 'sealed');
  assert.equal(made.screen.installed.preset, successorClaim.preset);
  await expectError(f.getOldPreset(successorKey, claim.preset), 404, 'PRESET_UNKNOWN');
  assert.equal((await f.seal(release)).repeated, true);
});

test('concurrent grants are idempotent and a lost response can re-fetch the same permission', async t => {
  const f = await fixture(t);
  const screen = await f.enroll();
  const { item } = await f.content('Opening label');
  const release = await f.release(1, [item]);
  await f.seal(release);
  await f.schedule(1_800_000_000_000);
  const claim = await f.preset(screen);
  const confirmations = await Promise.all([
    f.request(screen.name, 'presets/' + claim.preset + '/confirm', 'POST',
      signedPresetReceipt(claim, claim.sealed.items.map(entry => ({
        slot: item.slot, digest: entry.digest, sealedDigest: entry.sealedDigest
      })), screen.name, screen.keyId, screen.privateKey)),
    f.request(screen.name, 'presets/' + claim.preset + '/confirm', 'POST',
      signedPresetReceipt(claim, claim.sealed.items.map(entry => ({
        slot: item.slot, digest: entry.digest, sealedDigest: entry.sealedDigest
      })), screen.name, screen.keyId, screen.privateKey))
  ]);
  assert.equal(confirmations.filter(entry => entry.confirmation.repeated).length, 1);
  const checked = await Promise.all([f.unseal(screen, claim.preset), f.unseal(screen, claim.preset)]);
  assert.equal(new Set(checked.map(entry => entry.grant)).size, 1);
  assert.equal(checked.filter(entry => entry.repeated).length, 1);
});

test('withdrawal before unsealing leaves caches sealed while granted installs stop playing', async t => {
  const f = await fixture(t);
  const granted = await f.enroll('granted');
  const waiting = await f.enroll('waiting');
  const { item } = await f.content('Exhibit caption');
  const release = await f.release(1, [item]);
  await f.seal(release);
  await f.schedule(1_800_000_000_000);
  const waitingClaim = await f.preset(waiting);
  const waitingPrepared = await f.agent(waiting).prepare('garden');
  assert.equal(waitingPrepared.screen.playback.state, 'sealed');
  const grantedClaim = await f.preset(granted);
  await f.agent(granted).prepare('garden');
  await f.unseal(granted, grantedClaim.preset);
  await f.agent(granted).unseal('garden');
  const before = await f.state(granted);
  assert.equal(before.playback.state, 'current');
  await f.withdraw(release, 'Opening authorization changed');
  assert.equal((await f.state(granted)).playback.reason, 'manifest_withdrawn');
  assert.equal((await f.state(granted)).installed.stage, 'installed');
});

test('a substituted show time fences stale presets and a later grant must match the new schedule', async t => {
  const f = await fixture(t);
  const screen = await f.enroll();
  const { item } = await f.content('Versioned caption');
  const first = await f.release(1, [item]);
  await f.seal(first);
  const claim = await f.preset(screen);
  await f.agent(screen).prepare('garden');
  const replacement = await f.release(2, [item]);
  await f.seal(replacement);
  assert.equal((await f.state(screen)).playback.state, 'sealed');
  const stale = claim.sealed.items[0];
  await expectError(f.client(screen.name).sealedSegment(claim.preset,
    { slot: 'caption', sealedDigest: stale.sealedDigest, sealedSize: stale.sealedSize },
    0, 8), 410, 'PRESET_FENCED');
  const fetched = await f.preset(screen);
  assert.equal(fetched.manifest.digest, replacement.digest);
  assert.notEqual(fetched.preset, claim.preset);
  assert.equal(fetched.sealed.manifest, replacement.digest);
  const reprepared = await f.agent(screen).prepare('garden');
  assert.equal(reprepared.screen.installed.stage, 'sealed');
  assert.equal(reprepared.screen.installed.preset, fetched.preset);
  await f.schedule(1_800_000_000_000);
  const fresh = fetched;
  const grant = await f.unseal(screen, fresh.preset);
  assert.equal(grant.manifest.digest, replacement.digest);
  await f.agent(screen).unseal('garden');
  assert.equal((await f.state(screen)).playback.state, 'current');
  await f.schedule(1_800_000_000_100);
  assert.equal((await f.state(screen)).playback.state, 'revoked');
  assert.equal((await f.state(screen)).playback.reason, 'unseal_revoked');
  assert.equal((await f.agent(screen).playback('garden')).playable, null);
  const oldGrant = await f.request(screen.name, 'unseals/' + grant.grant);
  assert.ok(oldGrant.revokedAt >= 1_800_000_000_000);
  assert.equal(oldGrant.revokedReason, 'show_rescheduled');
  f.advance(200);
  const renewed = await f.unseal(screen, fresh.preset);
  assert.notEqual(renewed.grant, grant.grant);
  assert.equal(renewed.showRevision, 2);
  assert.equal(renewed.revokedAt, null);
});

test('revocation distinguishes never-granted from granted-then-revoked and keeps the record', async t => {
  const f = await fixture(t);
  const screen = await f.enroll();
  const { item } = await f.content('Selected work');
  const release = await f.release(1, [item]);
  await f.seal(release);
  await f.schedule(1_800_000_000_000);
  const claim = await f.preset(screen);
  await f.agent(screen).prepare('garden');
  const sealedState = await f.monitor(screen);
  assert.equal(sealedState.preparation.stage, 'sealed');
  assert.equal(sealedState.preparation.unseals.length, 0);
  const envelope = signedPresetReceipt(claim, claim.sealed.items.map(entry => ({
    slot: item.slot, digest: entry.digest, sealedDigest: entry.sealedDigest
  })), screen.name, screen.keyId, screen.privateKey);
  const confirmed = await f.request(screen.name, 'presets/' + claim.preset + '/confirm', 'POST',
    envelope);
  assert.equal(confirmed.confirmation.repeated, true);
  const grant = await f.unseal(screen, claim.preset);
  const revoked = await f.revoke(grant.grant);
  assert.equal(revoked.repeated, false);
  assert.equal((await f.revoke(grant.grant)).repeated, true);
  await expectError(f.revoke(grant.grant, 'Different reason'), 409, 'UNSEAL_REVOKE_FINAL');
  const monitor = await f.monitor(screen);
  assert.equal(monitor.preparation.stage, 'sealed');
  assert.equal(monitor.installed.stage, 'sealed');
  assert.equal(monitor.preparation.unseals.length, 1);
  assert.equal(monitor.preparation.unseals[0].revokedAt, revoked.revokedAt);
  assert.equal(monitor.preparation.unseals[0].revokedReason, 'Playback permission withdrawn');
  const refetched = await f.request(screen.name, 'unseals/' + grant.grant);
  assert.equal(refetched.grant, grant.grant);
  assert.equal(refetched.revokedAt, revoked.revokedAt);
  await expectError(f.unseal(screen, claim.preset), 409, 'UNSEAL_REVOKED');
});
