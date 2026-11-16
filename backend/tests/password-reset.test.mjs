import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

/** Password reset token lifecycle, in process, against its own database. */
const dir = mkdtempSync(join(tmpdir(), 'sf-reset-unit-'));
process.env.SF_DB_PATH = join(dir, 'unit.db');
process.env.SF_DATA_DIR = dir;

const db = await import('../src/db.js');
db.migrate();
const tokens = await import('../src/services/passwordReset.js');
const templates = await import('../src/services/email/templates.js');
const { hashPasswordAsync, verifyPasswordAsync } = await import('../src/lib/auth.js');
const { createEmailService } = await import('../src/services/email/service.js');

const ts = db.nowIso();
const ORG = 'org_reset_unit';
db.run(`INSERT INTO organizations (id, name, slug, plan, settings, created_at, updated_at) VALUES (?, 'Reset Unit', 'reset-unit', 'team', '{}', ?, ?)`, ORG, ts, ts);
const originalHash = await hashPasswordAsync('Original#2026');
db.run(
  `INSERT INTO users (id, org_id, email, name, password_hash, role, status, created_at, updated_at)
   VALUES ('usr_reset_unit', ?, 'reset@example.test', 'Reset Unit', ?, 'admin', 'active', ?, ?)`,
  ORG, originalHash, ts, ts,
);
db.run('UPDATE users SET email_verified = 1 WHERE id = ?', 'usr_reset_unit');

after(() => {
  try { db.db.close(); } catch { /* already closed */ }
  rmSync(dir, { recursive: true, force: true });
});

test('only the hash is stored, the token expires in 30 minutes and reissue revokes the old link', () => {
  const issued = tokens.issuePasswordResetToken('usr_reset_unit', { ip: '127.0.0.1', userAgent: 'unit-test' });
  const row = db.get('SELECT * FROM password_reset_tokens ORDER BY rowid DESC LIMIT 1');
  assert.equal(row.token_hash, createHash('sha256').update(issued.token).digest('hex'));
  assert.notEqual(row.token_hash, issued.token);
  assert.equal(row.requested_ip, '127.0.0.1');
  const ttlMinutes = Math.round((new Date(issued.expiresAt).getTime() - Date.now()) / 60_000);
  assert.equal(ttlMinutes, 30);
  assert.equal(tokens.activeResetTokenCount('usr_reset_unit'), 1);

  const second = tokens.issuePasswordResetToken('usr_reset_unit');
  assert.equal(tokens.activeResetTokenCount('usr_reset_unit'), 1);
  const stale = tokens.resetPasswordWithToken({ token: issued.token, passwordHash: originalHash });
  assert.equal(stale.ok, false);
  assert.equal(stale.code, 'used');

  // Keep only the newest token for the reset tests below.
  assert.equal(tokens.activeResetTokenCount('usr_reset_unit'), 1);
  assert.ok(second.token);
});

test('a valid token changes the password, revokes sessions and cannot be replayed', async () => {
  const user = db.get('SELECT id, org_id FROM users WHERE id = ?', 'usr_reset_unit');
  db.run('INSERT INTO sessions (id, user_id, org_id, expires_at, ip, user_agent, csrf_hash, created_at) VALUES (?, ?, ?, ?, NULL, NULL, ?, ?)',
    'sess_live', user.id, user.org_id, new Date(Date.now() + 3600_000).toISOString(), 'csrf', ts);
  db.run('INSERT INTO sessions (id, user_id, org_id, expires_at, ip, user_agent, csrf_hash, created_at) VALUES (?, ?, ?, ?, NULL, NULL, ?, ?)',
    'sess_other', user.id, user.org_id, new Date(Date.now() + 3600_000).toISOString(), 'csrf', ts);

  const issued = tokens.issuePasswordResetToken(user.id);
  const newHash = await hashPasswordAsync('Replaced#2026');
  const result = tokens.resetPasswordWithToken({ token: issued.token, passwordHash: newHash });
  assert.equal(result.ok, true);
  assert.equal(result.sessionsRevoked, 2);
  assert.equal(db.get('SELECT COUNT(*) AS c FROM sessions WHERE user_id = ?', user.id).c, 0);
  const stored = db.get('SELECT password_hash FROM users WHERE id = ?', user.id).password_hash;
  assert.equal(await verifyPasswordAsync('Replaced#2026', stored), true);
  assert.equal(await verifyPasswordAsync('Original#2026', stored), false);

  assert.equal(tokens.resetPasswordWithToken({ token: issued.token, passwordHash: newHash }).code, 'used');
});

test('an expired token is refused and leaves the password unchanged', async () => {
  const issued = tokens.issuePasswordResetToken('usr_reset_unit', { now: Date.now() - 31 * 60_000 });
  const before = db.get('SELECT password_hash FROM users WHERE id = ?', 'usr_reset_unit').password_hash;
  const result = tokens.resetPasswordWithToken({ token: issued.token, passwordHash: await hashPasswordAsync('Another#2026') });
  assert.equal(result.ok, false);
  assert.equal(result.code, 'expired');
  assert.equal(db.get('SELECT password_hash FROM users WHERE id = ?', 'usr_reset_unit').password_hash, before);
});

test('a failed write rolls the whole reset back, token included', async () => {
  const issued = tokens.issuePasswordResetToken('usr_reset_unit');
  const before = db.get('SELECT password_hash FROM users WHERE id = ?', 'usr_reset_unit').password_hash;
  // A null hash violates the users.password_hash constraint, so the password
  // write fails after the token update. Both must roll back together.
  assert.throws(() => tokens.resetPasswordWithToken({ token: issued.token, passwordHash: null }));
  const row = db.get('SELECT consumed_at FROM password_reset_tokens WHERE id = ?', issued.id);
  assert.equal(row.consumed_at, null);
  assert.equal(db.get('SELECT password_hash FROM users WHERE id = ?', 'usr_reset_unit').password_hash, before);
});

test('the reset email carries the link and the single use warning', () => {
  const message = templates.passwordResetEmail({
    link: 'https://app.example/reset-password?token=abc&next=<script>',
    email: 'user+<b>@example.test',
    expiresAt: new Date(Date.now() + 30 * 60_000).toISOString(),
  });
  assert.match(message.subject, /Reset your SecureFlow AI password/);
  assert.ok(message.html.includes('&lt;b&gt;'));
  assert.ok(!message.html.includes('<b>@example.test'));
  assert.ok(message.text.includes('https://app.example/reset-password?token=abc&next=<script>'));
  assert.ok(!message.html.includes('<script>'));
  assert.ok(message.html.includes('&amp;next='));
  assert.match(message.text, /used once|expires/i);
  assert.match(message.text, /ignore this message/i);
});

test('the email service sends a reset link and never claims delivery without a provider', async () => {
  const sent = [];
  const working = createEmailService(
    { APP_BASE_URL: 'https://app.example', EMAIL_FROM: 'SecureFlow <no-reply@example.test>', RESEND_API_KEY: 'test' },
    { provider: { configured: true, send: async (message) => { sent.push(message); return { ok: true, id: 'email_reset_1' }; } } },
  );
  const result = await working.sendPasswordReset({ to: 'a@example.test', token: 'raw-reset-token', expiresAt: new Date().toISOString() });
  assert.equal(result.ok, true);
  assert.match(sent[0].html, /https:\/\/app\.example\/reset-password\?token=raw-reset-token/);

  const absent = createEmailService({ APP_BASE_URL: 'https://app.example' }, { provider: { configured: false, send: async () => ({ ok: true }) } });
  assert.equal((await absent.sendPasswordReset({ to: 'a@example.test', token: 't', expiresAt: new Date().toISOString() })).code, 'not_configured');
});
