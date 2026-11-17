import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import {
  createBackup, restoreBackup, verifyBackup,
} from '../scripts/backup.mjs';
import { setBackupAudit } from '../src/services/backup/service.js';
import { createKeyring, loadKeyring, BackupKeyError } from '../src/services/backup/keys.js';
import { encryptFile, inspectBackup } from '../src/services/backup/encryption.js';
import { BackupFormatError } from '../src/services/backup/format.js';

const demo = resolve(process.cwd(), '..', 'demo', 'secureflow-demo.db');
const scratch = () => mkdtempSync(join(tmpdir(), 'sf-backup-sec-'));
const keyring = (id = 'v1') => createKeyring({ keys: { [id]: randomBytes(32).toString('base64') }, activeId: id });

async function makeBackup(dir, keys = keyring()) {
  return createBackup({ source: demo, outDir: dir, label: 'sec', keep: 3, keyring: keys, audit: false });
}

function flipByte(path, offset) {
  const buffer = readFileSync(path);
  buffer[offset] ^= 0xff;
  writeFileSync(path, buffer);
}

test('the artifact contains no plaintext database content', async () => {
  const dir = scratch();
  try {
    const backup = await makeBackup(dir);
    const bytes = readFileSync(backup.path);
    assert.equal(bytes.subarray(0, 4).toString('ascii'), 'SFBK');
    assert.equal(bytes.includes(Buffer.from('SQLite format 3')), false, 'no SQLite header');
    assert.equal(bytes.includes(Buffer.from('organizations')), false, 'no table names');
    assert.equal(bytes.includes(Buffer.from('CREATE TABLE')), false, 'no schema text');
    const header = await inspectBackup(backup.path);
    assert.equal(header.algorithm, 'AES-256-GCM');
    assert.equal(header.formatVersion, 1);
    assert.equal(header.keyId, 'v1');
    assert.ok(header.plaintextBytes > 0);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('every backup uses a fresh nonce under the same key', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const first = await makeBackup(dir, keys);
    const second = await makeBackup(dir, keys);
    const nonceOf = (path) => {
      const bytes = readFileSync(path);
      const headerLength = bytes.readUInt32BE(6);
      const header = JSON.parse(bytes.subarray(10, 10 + headerLength).toString('utf8'));
      return header.nonce;
    };
    assert.notEqual(nonceOf(first.path), nonceOf(second.path));
    assert.notEqual(readFileSync(first.path).subarray(10).toString('base64'), readFileSync(second.path).subarray(10).toString('base64'));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the right key verifies, the wrong key and a missing key do not', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const backup = await makeBackup(dir, keys);
    assert.equal((await verifyBackup({ path: backup.path, keyring: keys, audit: false })).ok, true);

    const wrong = await verifyBackup({ path: backup.path, keyring: keyring(), audit: false });
    assert.equal(wrong.ok, false);
    assert.equal(wrong.reason, 'authentication_failed');

    const empty = createKeyring({ keys: {}, activeId: null });
    const missing = await verifyBackup({ path: backup.path, keyring: empty, audit: false });
    assert.equal(missing.ok, false);
    assert.equal(missing.reason, 'key_unavailable');
    assert.equal(missing.keyId, 'v1');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a modified ciphertext, tag or authenticated header is rejected', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const backup = await makeBackup(dir, keys);
    const size = statSync(backup.path).size;

    const ciphertextCopy = join(dir, 'flipped-ct.sfbk');
    writeFileSync(ciphertextCopy, readFileSync(backup.path));
    flipByte(ciphertextCopy, 200);
    const ct = await verifyBackup({ path: ciphertextCopy, keyring: keys, audit: false });
    assert.equal(ct.ok, false);
    assert.equal(ct.reason, 'authentication_failed');

    const tagCopy = join(dir, 'flipped-tag.sfbk');
    writeFileSync(tagCopy, readFileSync(backup.path));
    flipByte(tagCopy, size - 1);
    const tag = await verifyBackup({ path: tagCopy, keyring: keys, audit: false });
    assert.equal(tag.ok, false);
    assert.equal(tag.reason, 'authentication_failed');

    // Change the creation timestamp inside the header without changing its length.
    const headerCopy = join(dir, 'edited-header.sfbk');
    const original = readFileSync(backup.path);
    const headerLength = original.readUInt32BE(6);
    const header = JSON.parse(original.subarray(10, 10 + headerLength).toString('utf8'));
    header.createdAt = header.createdAt.replace(/\d{4}-\d{2}-\d{2}/, '2000-01-01');
    const tampered = Buffer.from(JSON.stringify(header), 'utf8');
    assert.equal(tampered.length, headerLength, 'the edited header keeps its length so offsets still parse');
    const rebuilt = Buffer.concat([original.subarray(0, 10), tampered, original.subarray(10 + headerLength)]);
    writeFileSync(headerCopy, rebuilt);
    const edited = await verifyBackup({ path: headerCopy, keyring: keys, audit: false });
    assert.equal(edited.ok, false);
    assert.equal(edited.reason, 'authentication_failed');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('an unsupported version, a wrong magic and a truncated file fail safely', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const backup = await makeBackup(dir, keys);

    const versionCopy = join(dir, 'version.sfbk');
    const versionBytes = readFileSync(backup.path);
    versionBytes.writeUInt8(2, 4);
    writeFileSync(versionCopy, versionBytes);
    assert.equal((await verifyBackup({ path: versionCopy, keyring: keys, audit: false })).reason, 'unsupported_version');

    const magicCopy = join(dir, 'magic.sfbk');
    const magicBytes = readFileSync(backup.path);
    magicBytes.write('NOPE', 0, 'ascii');
    writeFileSync(magicCopy, magicBytes);
    assert.equal((await verifyBackup({ path: magicCopy, keyring: keys, audit: false })).reason, 'not_a_backup');

    const shortCopy = join(dir, 'short.sfbk');
    writeFileSync(shortCopy, readFileSync(backup.path).subarray(0, 40));
    assert.equal((await verifyBackup({ path: shortCopy, keyring: keys, audit: false })).reason, 'truncated');

    const blankCopy = join(dir, 'blank.sfbk');
    writeFileSync(blankCopy, 'not a backup at all');
    assert.equal((await verifyBackup({ path: blankCopy, keyring: keys, audit: false })).reason, 'not_a_backup');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('an authenticated file that is not a database is rejected on deep verification', async () => {
  const dir = scratch();
  try {
    const keys = keyring('v2');
    const plaintext = join(dir, 'payload.bin');
    writeFileSync(plaintext, 'this is authenticated but is not sqlite', 'utf8');
    const artifact = join(dir, 'payload.sfbk');
    await encryptFile({ sourcePath: plaintext, destPath: artifact, key: keys.key('v2'), keyId: 'v2' });
    const result = await verifyBackup({ path: artifact, keyring: keys, audit: false });
    assert.equal(result.ok, false);
    assert.ok(['unreadable', 'schema_invalid', 'integrity_check_failed'].includes(result.reason), result.reason);
    await assert.rejects(
      restoreBackup({ backup: artifact, target: join(dir, 'never.db'), keyring: keys, audit: false }),
      (error) => error.code === result.reason,
    );
    assert.equal(existsSync(join(dir, 'never.db')), false);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('restore refuses a tampered artifact and leaves the target untouched', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const backup = await makeBackup(dir, keys);
    const target = join(dir, 'target.db');
    writeFileSync(target, 'original content', 'utf8');
    // Rewrite the sidecar so the checksum matches the tampered file. Only the
    // authentication tag can catch this, which is the point of the test.
    const digest = (await import('node:crypto')).createHash('sha256').update(readFileSync(backup.path)).digest('hex');
    flipByte(backup.path, 300);
    const tamperedDigest = (await import('node:crypto')).createHash('sha256').update(readFileSync(backup.path)).digest('hex');
    assert.notEqual(digest, tamperedDigest);
    writeFileSync(`${backup.path}.sha256`, `${tamperedDigest}  ${backup.name}\n`, 'utf8');
    await assert.rejects(
      restoreBackup({ backup: backup.path, target, force: true, keyring: keys, audit: false }),
      (error) => error.code === 'authentication_failed',
    );
    assert.equal(readFileSync(target, 'utf8'), 'original content');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('key rotation keeps old backups restorable and records the new key id', async () => {
  const dir = scratch();
  try {
    const v1 = randomBytes(32).toString('base64');
    const v2 = randomBytes(32).toString('base64');
    const onlyV1 = createKeyring({ keys: { v1 }, activeId: 'v1' });
    const rotated = createKeyring({ keys: { v1, v2 }, activeId: 'v2' });

    const old = await makeBackup(dir, onlyV1);
    const fresh = await makeBackup(dir, rotated);
    assert.equal(old.keyId, 'v1');
    assert.equal(fresh.keyId, 'v2');

    assert.equal((await verifyBackup({ path: old.path, keyring: rotated, audit: false })).ok, true, 'an old backup still verifies after rotation');
    assert.equal((await verifyBackup({ path: fresh.path, keyring: rotated, audit: false })).ok, true);

    const withoutV1 = createKeyring({ keys: { v2 }, activeId: 'v2' });
    assert.equal((await verifyBackup({ path: old.path, keyring: withoutV1, audit: false })).reason, 'key_unavailable');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a key of the wrong length is refused instead of stretched', () => {
  assert.throws(() => createKeyring({ keys: { v1: Buffer.alloc(16).toString('base64') }, activeId: 'v1' }), (error) => error.code === 'backup_key_invalid');
  assert.throws(() => createKeyring({ keys: { v1: 'not base64 at all' }, activeId: 'v1' }), (error) => error.code === 'backup_key_invalid');
  assert.throws(() => createKeyring({ keys: { 'bad id!': randomBytes(32).toString('base64') }, activeId: 'bad id!' }), (error) => error.code === 'backup_key_id_invalid');
  assert.throws(() => createKeyring({ keys: { v1: randomBytes(32).toString('base64') }, activeId: 'v2' }), (error) => error.code === 'backup_key_missing');
});

test('the environment loader fails closed when no key is configured', () => {
  assert.throws(() => loadKeyring({}), (error) => error instanceof BackupKeyError && error.code === 'backup_key_missing');
  assert.throws(() => loadKeyring({ BACKUP_ENCRYPTION_KEY: 'short' }), (error) => error.code === 'backup_key_invalid');
  const ring = loadKeyring({ BACKUP_ENCRYPTION_KEY: randomBytes(32).toString('base64'), BACKUP_ENCRYPTION_KEY_ID: 'k9' });
  assert.equal(ring.activeId, 'k9');
  assert.equal(ring.key('k9').length, 32);
});

test('a hex key and a base64url key of the right length are accepted', () => {
  const hex = randomBytes(32).toString('hex');
  const url = randomBytes(32).toString('base64url');
  assert.equal(loadKeyring({ BACKUP_ENCRYPTION_KEY: hex }).key('v1').length, 32);
  assert.equal(loadKeyring({ BACKUP_ENCRYPTION_KEY: url }).key('v1').length, 32);
});

test('a second backup cannot start while one holds the lock', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const first = createBackup({ source: demo, outDir: dir, label: 'lock', keep: 3, keyring: keys, audit: false });
    const second = createBackup({ source: demo, outDir: dir, label: 'lock', keep: 3, keyring: keys, audit: false });
    const results = await Promise.allSettled([first, second]);
    const rejected = results.filter((item) => item.status === 'rejected');
    assert.equal(rejected.length, 1);
    assert.equal(rejected[0].reason.code, 'backup_in_progress');
    assert.equal(results.filter((item) => item.status === 'fulfilled').length, 1);
    assert.equal(readdirSync(dir).filter((name) => name.endsWith('.lock')).length, 0, 'the lock is released');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('a label cannot escape the backup directory', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const result = await createBackup({ source: demo, outDir: dir, label: '../../etc/passwd', keep: 3, keyring: keys, audit: false });
    assert.equal(resolve(result.path).startsWith(resolve(dir)), true);
    assert.match(result.name, /^[a-z0-9-]+-\d{4}-[0-9TZ-]+-etc-passwd-[0-9a-f]{8}\.sfbk$/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('audit events are recorded without key material', async () => {
  const dir = scratch();
  const events = [];
  const keys = keyring();
  try {
    setBackupAudit(async (event, detail) => { events.push({ event, ...detail }); });
    const backup = await createBackup({ source: demo, outDir: dir, label: 'audit', keep: 3, keyring: keys, audit: true });
    await verifyBackup({ path: backup.path, keyring: keys, audit: true });
    await verifyBackup({ path: backup.path, keyring: keyring(), audit: true });
    await restoreBackup({ backup: backup.path, target: join(dir, 'audit-target.db'), keyring: keys, audit: true });

    const names = events.map((item) => item.event);
    assert.ok(names.includes('backup.create_started'));
    assert.ok(names.includes('backup.created'));
    assert.ok(names.includes('backup.verified'));
    assert.ok(names.includes('backup.verify_failed'));
    assert.ok(names.includes('backup.restore_started'));
    assert.ok(names.includes('backup.restored'));

    const serialized = JSON.stringify(events);
    assert.equal(serialized.includes(keys.key('v1').toString('base64')), false, 'no key material in audit metadata');
    assert.equal(serialized.includes(keys.key('v1').toString('hex')), false);
    assert.ok(events.find((item) => item.event === 'backup.created').metadata.sha256.length === 64);
    assert.equal(events.find((item) => item.event === 'backup.verify_failed').result, 'failure');
  } finally {
    setBackupAudit(null);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the published artifact is not readable as a database and is mode 600 where supported', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const backup = await makeBackup(dir, keys);
    assert.throws(() => {
      const db = new DatabaseSync(backup.path, { readOnly: true });
      try { db.prepare('SELECT COUNT(*) AS c FROM users').get(); } finally { db.close(); }
    });
    if (process.platform !== 'win32') {
      assert.equal(statSync(backup.path).mode & 0o777, 0o600);
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('the encrypted file is a valid envelope and its tag is 16 bytes', async () => {
  const dir = scratch();
  try {
    const keys = keyring();
    const backup = await makeBackup(dir, keys);
    const header = await inspectBackup(backup.path);
    const bytes = readFileSync(backup.path);
    const headerLength = bytes.readUInt32BE(6);
    const total = 10 + headerLength + header.plaintextBytes + 16;
    assert.equal(bytes.length, total);
    const bad = join(dir, 'bad-format.sfbk');
    writeFileSync(bad, Buffer.concat([Buffer.from('SFBK'), Buffer.from([1, 9, 0, 0, 0, 2, 123, 125])]));
    await assert.rejects(inspectBackup(bad), (error) => error instanceof BackupFormatError && error.code === 'unsupported_algorithm');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
