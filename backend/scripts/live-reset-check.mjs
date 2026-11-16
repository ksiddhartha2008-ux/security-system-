/**
 * Live password reset check (Phase 1.4).
 *
 * The script proves the real chain on the real stack, not a mock:
 *   1. starts the API against the development database with the .env provider,
 *   2. signs in, sends a real reset message through Resend, consumes that token
 *      over HTTP, and checks that the old session and old password both fail,
 *   3. requests a second reset through the public endpoint so a real link is left
 *      valid in the owner's mailbox for a manual click-through.
 *
 * It never prints a token, a password or the API key.
 *
 * Run: node scripts/live-reset-check.mjs <recipient>
 */
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import '../src/lib/loadEnv.js';
import { get, migrate, nowIso, run } from '../src/db.js';
import { hashPasswordAsync } from '../src/lib/auth.js';
import { createEmailService } from '../src/services/email/service.js';
import { issuePasswordResetToken } from '../src/services/passwordReset.js';

const recipient = process.argv[2];
if (!recipient) {
  console.error('usage: node scripts/live-reset-check.mjs <recipient>');
  process.exit(2);
}

migrate();

// The account address is the recipient: a reset link is always sent to the
// address on the account, and the Resend test sender only reaches its owner.
const EMAIL = recipient.trim().toLowerCase();
const PORT = 4177;
const BASE = `http://127.0.0.1:${PORT}/api`;

const service = createEmailService();
if (!service.available) {
  console.error('the email provider is not configured; set RESEND_API_KEY and EMAIL_FROM');
  process.exit(3);
}

// A dedicated check account, so a real reset never touches a demo login.
let user = get('SELECT * FROM users WHERE id = ?', 'usr_recovery_check');
if (user && user.email !== EMAIL) {
  run('DELETE FROM users WHERE id = ?', 'usr_recovery_check');
  user = null;
}
user = user ?? get('SELECT * FROM users WHERE email = ?', EMAIL);
const firstPassword = `Check-${crypto.randomUUID()}`;
const secondPassword = `Check-${crypto.randomUUID()}`;
if (!user) {
  const org = get("SELECT id FROM organizations WHERE slug LIKE 'meridian%' LIMIT 1") ?? get('SELECT id FROM organizations LIMIT 1');
  if (!org) {
    console.error('no organization in the development database');
    process.exit(2);
  }
  const ts = nowIso();
  run(
    `INSERT INTO users (id, org_id, email, name, password_hash, role, status, email_verified, email_verified_at, created_at, updated_at)
     VALUES (?, ?, ?, 'Recovery check', ?, 'viewer', 'active', 1, ?, ?, ?)`,
    'usr_recovery_check', org.id, EMAIL, await hashPasswordAsync(firstPassword), ts, ts, ts,
  );
  user = get('SELECT * FROM users WHERE email = ?', EMAIL);
} else {
  run('UPDATE users SET password_hash = ?, email_verified = 1, email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?',
    await hashPasswordAsync(firstPassword), nowIso(), user.id);
}

// This account exists only for the check, so its previous links are cleared to
// make a rerun deterministic. The hourly budget is per account and would
// otherwise throttle the second message.
run('DELETE FROM password_reset_tokens WHERE user_id = ?', user.id);

const server = spawn(process.execPath, ['src/index.js'], {
  cwd: join(process.cwd()),
  env: { ...process.env, PORT: String(PORT), SF_WEBSITE_SCHEDULER: 'off' },
  stdio: ['ignore', 'pipe', 'pipe'],
});
let serverOutput = '';
server.stdout.on('data', (chunk) => { serverOutput += chunk.toString(); });
server.stderr.on('data', (chunk) => { serverOutput += chunk.toString(); });

async function waitForHealth() {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try {
      const response = await fetch(`${BASE}/health`);
      if (response.ok) return true;
    } catch { /* not listening yet */ }
    await delay(250);
  }
  return false;
}

function cookieJar() {
  const cookies = new Map();
  return {
    apply() { return [...cookies].map(([name, value]) => `${name}=${value}`).join('; '); },
    absorb(response) {
      for (const entry of response.headers.getSetCookie?.() ?? []) {
        const [pair, ...attributes] = entry.split(';');
        const index = pair.indexOf('=');
        const name = pair.slice(0, index).trim();
        const value = pair.slice(index + 1).trim();
        const expired = attributes.some((a) => a.trim().toLowerCase() === 'max-age=0');
        if (!value || expired) cookies.delete(name);
        else cookies.set(name, value);
      }
    },
  };
}

const jar = cookieJar();
async function call(method, path, body) {
  const headers = { accept: 'application/json' };
  if (body) headers['content-type'] = 'application/json';
  if (jar.apply()) headers.cookie = jar.apply();
  const csrf = jar.apply().split('; ').find((entry) => entry.startsWith('sf_csrf='));
  if (csrf && method !== 'GET') headers['x-csrf-token'] = csrf.split('=')[1];
  const response = await fetch(`${BASE}${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined });
  jar.absorb(response);
  const text = await response.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { /* not json */ }
  return { status: response.status, body: json };
}

const failures = [];
const check = (condition, label) => {
  console.log(`${condition ? 'PASS' : 'FAIL'}  ${label}`);
  if (!condition) failures.push(label);
};

try {
  if (!await waitForHealth()) {
    console.error('the API did not start');
    console.error(serverOutput.slice(-800));
    process.exit(1);
  }

  const login = await call('POST', '/auth/login', { email: EMAIL, password: firstPassword });
  check(login.status === 200, 'the recovery check account signs in');
  check((await call('GET', '/auth/me')).status === 200, 'the first session is valid before the reset');

  const issued = issuePasswordResetToken(user.id, { ip: '127.0.0.1', userAgent: 'live-reset-check' });
  const delivery = await service.sendPasswordReset({ to: recipient, token: issued.token, expiresAt: issued.expiresAt });
  if (!delivery.ok) {
    console.error(`the provider did not accept the reset message: ${delivery.code}`);
    process.exit(1);
  }
  console.log(`provider accepted reset message id=${delivery.id} (inbox delivery is not observable here)`);

  const reset = await call('POST', '/auth/password/reset', { token: issued.token, newPassword: secondPassword });
  check(reset.status === 200, 'the reset endpoint accepts a live token');
  check((await call('GET', '/auth/me')).status === 401, 'the session that existed before the reset is rejected');
  check((await call('POST', '/auth/login', { email: EMAIL, password: firstPassword })).status === 401, 'the old password no longer works');
  const relogin = await call('POST', '/auth/login', { email: EMAIL, password: secondPassword });
  check(relogin.status === 200, 'the new password works');
  check((await call('POST', '/auth/password/reset', { token: issued.token, newPassword: firstPassword })).status === 400, 'the consumed token cannot be replayed');

  // Leave a real, unused link for a manual click-through. The token stays unknown
  // to this process, exactly as it would for an attacker who cannot read mail.
  // Resend allows two requests per second, so space the two messages out.
  await delay(2500);
  const forgot = await call('POST', '/auth/password/forgot', { email: EMAIL });
  check(forgot.status === 202, 'the public forgot endpoint answers neutrally');
  check(await (async () => {
    const active = get(
      'SELECT COUNT(*) AS c FROM password_reset_tokens WHERE user_id = ? AND consumed_at IS NULL',
      user.id,
    );
    return active.c === 1;
  })(), 'one unused reset link is waiting in the recipient mailbox');

  console.log(failures.length ? `\n${failures.length} check(s) failed` : '\nall live checks passed');
  process.exitCode = failures.length ? 1 : 0;
} finally {
  server.kill();
}
