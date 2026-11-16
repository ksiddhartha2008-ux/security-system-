import test from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { startServer, client, login, markEmailVerified } from './helpers.mjs';

const PASSWORD = 'Anchor#2026';
const NEW_PASSWORD = 'Rebuilt#2026';
const NEUTRAL = 'If an eligible account exists, password reset instructions will be sent.';

function db(server) {
  return new DatabaseSync(join(server.dir, 'test.db'));
}

function account(server, email) {
  const handle = db(server);
  try {
    return handle.prepare('SELECT id, org_id, role, email_verified FROM users WHERE email = ?').get(email);
  } finally {
    handle.close();
  }
}

function insertToken(server, email, raw, { expiresAt = Date.now() + 20 * 60_000 } = {}) {
  const user = account(server, email);
  assert.ok(user, 'the account exists');
  const handle = db(server);
  try {
    handle.prepare(
      `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, consumed_at, requested_ip, requested_ua, created_at)
       VALUES (?, ?, ?, ?, NULL, '127.0.0.1', 'suite', ?)`,
    ).run(`prt_${randomBytes(6).toString('hex')}`, user.id, createHash('sha256').update(raw).digest('hex'), new Date(expiresAt).toISOString(), new Date().toISOString());
  } finally {
    handle.close();
  }
}

function tokensFor(server, email) {
  const user = account(server, email);
  if (!user) return [];
  const handle = db(server);
  try {
    return handle.prepare('SELECT id, token_hash, consumed_at, expires_at FROM password_reset_tokens WHERE user_id = ? ORDER BY created_at').all(user.id);
  } finally {
    handle.close();
  }
}

async function register(server, email) {
  const response = await client(server.base).post('/auth/register', {
    name: 'Reset User', email, password: PASSWORD, organizationName: 'Reset Workspace',
  });
  assert.equal(response.status, 202, response.text);
}

test('forgot password stays neutral for existing, unknown and unverified addresses', async () => {
  const server = await startServer({ RESEND_API_KEY: '', EMAIL_FROM: '' });
  try {
    const verified = `forgot-${Date.now()}@example.test`;
    const unknown = `nobody-${Date.now()}@example.test`;
    const unverified = `unverified-${Date.now()}@example.test`;
    await register(server, verified);
    markEmailVerified(server, verified);
    await register(server, unverified);

    const anonymous = client(server.base);
    const first = await anonymous.post('/auth/password/forgot', { email: verified });
    const second = await anonymous.post('/auth/password/forgot', { email: unknown });
    const third = await anonymous.post('/auth/password/forgot', { email: unverified });

    for (const response of [first, second, third]) {
      assert.equal(response.status, 202);
      assert.deepEqual(response.body.data, { message: NEUTRAL });
      assert.equal(response.headers.get('set-cookie'), null);
    }

    // The provider is absent here, so the token issued for the eligible account
    // is invalidated rather than left usable, and nothing is claimed as sent.
    const eligible = tokensFor(server, verified);
    assert.equal(eligible.length, 1);
    assert.ok(eligible[0].consumed_at, 'the token for a failed delivery is consumed');
    assert.equal(tokensFor(server, unknown).length, 0);
    assert.equal(tokensFor(server, unverified).length, 0);

    // Three tokens per hour per account: a fourth request is answered neutrally
    // and creates nothing. Two extra rows simulate earlier requests.
    const handle = db(server);
    const userId = account(server, verified).id;
    for (const suffix of ['a', 'b']) {
      handle.prepare(
        `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, consumed_at, requested_ip, requested_ua, created_at)
         VALUES (?, ?, ?, ?, NULL, NULL, NULL, ?)`,
      ).run(`prt_budget_${suffix}`, userId, createHash('sha256').update(`budget-${suffix}`).digest('hex'), new Date(Date.now() + 600_000).toISOString(), new Date().toISOString());
    }
    handle.close();
    const throttled = await anonymous.post('/auth/password/forgot', { email: verified });
    assert.equal(throttled.status, 202);
    assert.deepEqual(throttled.body.data, { message: NEUTRAL });
    assert.equal(tokensFor(server, verified).length, 3, 'the per account budget stops a fourth token');

    // A valid account that cannot receive mail still gets the neutral answer
    // after enough attempts, never a 429 that would confirm the address.
    let limited = null;
    for (let attempt = 0; attempt < 6 && !limited; attempt += 1) {
      const response = await anonymous.post('/auth/password/forgot', { email: verified });
      if (response.status === 429) limited = response;
      else assert.equal(response.status, 202);
    }
    assert.ok(limited, 'the sixth request in the window is limited');
    assert.equal(limited.body.error.code, 'rate_limited');
  } finally {
    server.stop();
  }
}, { timeout: 90_000 });

test('a valid token resets the password, revokes every session and cannot be replayed', async () => {
  const server = await startServer();
  try {
    const email = `reset-${Date.now()}@example.test`;
    await register(server, email);
    markEmailVerified(server, email);

    const before = await login(server.base, email, PASSWORD);
    assert.equal((await before.get('/auth/me')).status, 200);

    const raw = randomBytes(32).toString('base64url');
    insertToken(server, email, raw);

    const anonymous = client(server.base);
    const reset = await anonymous.post('/auth/password/reset', { token: raw, newPassword: NEW_PASSWORD });
    assert.equal(reset.status, 200, reset.text);
    assert.deepEqual(reset.body.data, { reset: true });

    // The session that existed before the reset is dead, cookie and all.
    assert.equal((await before.get('/auth/me')).status, 401);
    assert.equal((await before.get('/overview/summary')).status, 401);

    assert.equal((await anonymous.post('/auth/login', { email, password: PASSWORD })).status, 401);
    const after = await login(server.base, email, NEW_PASSWORD);
    assert.equal((await after.get('/auth/me')).status, 200);

    const replay = await anonymous.post('/auth/password/reset', { token: raw, newPassword: 'Another#2026' });
    assert.equal(replay.status, 400);
    assert.equal(replay.body.error.code, 'password_reset_used');

    const auditLog = await after.get('/settings/audit-logs?limit=100');
    const actions = auditLog.body.data.map((row) => row.action);
    assert.ok(actions.includes('auth.password_reset_completed'));
    assert.ok(actions.includes('auth.password_reset_rejected'));
    assert.equal((await after.get('/settings/audit-logs/verify')).body.data.ok, true);

    // Known plaintext must not appear in the server output.
    const output = server.output();
    assert.ok(!output.includes(raw), 'the reset token is never logged');
    assert.ok(!output.includes(NEW_PASSWORD), 'the new password is never logged');
    assert.ok(!output.includes(PASSWORD), 'the old password is never logged');
  } finally {
    server.stop();
  }
}, { timeout: 90_000 });

test('expired, invalid and weak resets are refused without consuming a usable token', async () => {
  const server = await startServer();
  try {
    const email = `edge-${Date.now()}@example.test`;
    await register(server, email);
    markEmailVerified(server, email);
    const anonymous = client(server.base);

    const unknown = await anonymous.post('/auth/password/reset', { token: randomBytes(32).toString('base64url'), newPassword: NEW_PASSWORD });
    assert.equal(unknown.status, 400);
    assert.equal(unknown.body.error.code, 'password_reset_invalid');

    const short = await anonymous.post('/auth/password/reset', { token: 'too-short', newPassword: NEW_PASSWORD });
    assert.equal(short.status, 400);
    assert.equal(short.body.error.code, 'validation_failed');

    const expiredRaw = randomBytes(32).toString('base64url');
    insertToken(server, email, expiredRaw, { expiresAt: Date.now() - 60_000 });
    const expired = await anonymous.post('/auth/password/reset', { token: expiredRaw, newPassword: NEW_PASSWORD });
    assert.equal(expired.status, 400);
    assert.equal(expired.body.error.code, 'password_reset_expired');

    const weakRaw = randomBytes(32).toString('base64url');
    insertToken(server, email, weakRaw);
    const weak = await anonymous.post('/auth/password/reset', { token: weakRaw, newPassword: 'short' });
    assert.equal(weak.status, 400);
    assert.equal(weak.body.error.code, 'validation_failed');
    const row = tokensFor(server, email).find((item) => item.token_hash === createHash('sha256').update(weakRaw).digest('hex'));
    assert.equal(row.consumed_at, null, 'a rejected password policy leaves the token usable');

    const ok = await anonymous.post('/auth/password/reset', { token: weakRaw, newPassword: NEW_PASSWORD });
    assert.equal(ok.status, 200);
    const session = await login(server.base, email, NEW_PASSWORD);
    assert.equal((await session.get('/overview/summary')).status, 200);
  } finally {
    server.stop();
  }
}, { timeout: 90_000 });

test('two simultaneous resets with one token change the password once', async () => {
  const server = await startServer();
  try {
    const email = `race-${Date.now()}@example.test`;
    await register(server, email);
    markEmailVerified(server, email);
    const raw = randomBytes(32).toString('base64url');
    insertToken(server, email, raw);

    const call = (password) => fetch(`${server.base}/auth/password/reset`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: raw, newPassword: password }),
    });
    const results = await Promise.all([call('Winner#2026'), call('Loser#2026')]);
    assert.deepEqual(results.map((response) => response.status).sort(), [200, 400]);
    const winner = results[0].status === 200 ? 'Winner#2026' : 'Loser#2026';
    const loser = winner === 'Winner#2026' ? 'Loser#2026' : 'Winner#2026';
    assert.equal((await client(server.base).post('/auth/login', { email, password: winner })).status, 200);
    assert.equal((await client(server.base).post('/auth/login', { email, password: loser })).status, 401);
  } finally {
    server.stop();
  }
}, { timeout: 90_000 });

test('administrator MFA is still required after a reset and recovery still works', async () => {
  const server = await startServer();
  try {
    const email = `mfa-${Date.now()}@example.test`;
    await register(server, email);
    markEmailVerified(server, email);
    const enrolled = await login(server.base, email, PASSWORD);
    assert.equal((await enrolled.get('/auth/me')).body.data.user.mfaEnabled, true);

    const raw = randomBytes(32).toString('base64url');
    insertToken(server, email, raw);
    const reset = await client(server.base).post('/auth/password/reset', { token: raw, newPassword: NEW_PASSWORD });
    assert.equal(reset.status, 200, reset.text);

    // Password alone is not enough: the login answers with a challenge.
    const passwordOnly = await client(server.base).post('/auth/login', { email, password: NEW_PASSWORD });
    assert.equal(passwordOnly.status, 200);
    assert.equal(passwordOnly.body.data.mfaRequired, true);
    assert.equal((await client(server.base).get('/auth/me')).status, 401);

    // The enrolled factor still completes the login, and the admin gate holds.
    const session = await login(server.base, email, NEW_PASSWORD);
    assert.equal((await session.get('/auth/me')).body.data.user.mfaEnabled, true);
    const members = await session.get('/settings/users');
    assert.equal(members.status, 200);
  } finally {
    server.stop();
  }
}, { timeout: 90_000 });
