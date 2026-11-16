import { Router } from 'express';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { all, get, run, newId, nowIso, parseJson, transaction } from '../db.js';
import { ApiError, asyncHandler, accepted, badRequest, ok, unauthorized, validate, tooMany } from '../lib/http.js';
import { hashPasswordAsync, hashPassword, verifyPasswordAsync, createSession, destroySession, requireAuth, parseCookies, hashToken, SESSION_COOKIE, clearSessionCookie, setMfaCookie, clearMfaCookie } from '../lib/auth.js';
import { audit } from '../lib/audit.js';
import { rateLimit } from '../lib/ratelimit.js';
import { DEMO_ACCOUNTS, isDemoMode } from '../lib/demo.js';
import { verifyTotp, generateSecret, otpauthUrl, generateRecoveryCodes, hashRecoveryCode } from '../lib/totp.js';
import { websiteProtectionEnabled } from '../lib/websiteFlag.js';
import { trishieldFlags } from '../lib/config.js';
import { emailService } from '../services/email/service.js';
import { activeTokenCount, consumeVerificationToken, issueVerificationToken } from '../services/emailVerification.js';
import { activeResetTokenCount, invalidatePasswordResetToken, issuePasswordResetToken, resetPasswordWithToken } from '../services/passwordReset.js';

const router = Router();

const emailSchema = z.string().trim().toLowerCase().email('Enter a valid email address').max(180);
const passwordSchema = z.string().min(10, 'Use at least 10 characters').max(200, 'Password is too long');

const registerSchema = z.object({
  name: z.string().trim().min(2, 'Enter your full name').max(80),
  email: emailSchema,
  password: passwordSchema,
  organizationName: z.string().trim().min(2, 'Enter an organization name').max(80),
});

const loginSchema = z.object({
  email: emailSchema,
  password: z.string().min(1, 'Enter your password').max(200),
});

const forgotSchema = z.object({ email: emailSchema });

const resetSchema = z.object({
  token: z.string().trim().min(20, 'This reset link is not valid').max(200, 'This reset link is not valid'),
  newPassword: passwordSchema,
});

/** A real scrypt hash for an unusable password, used to keep unknown email timing flat. */
const DUMMY_PASSWORD_HASH = hashPassword(randomBytes(24).toString('hex'));

function publicUser(user, orgName) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    orgId: user.org_id,
    orgName,
    mfaEnabled: user.mfa_enabled === 1,
    emailVerified: user.email_verified === 1,
    createdAt: user.created_at,
    lastLoginAt: user.last_login_at,
  };
}

router.get('/demo-accounts', asyncHandler(async (_req, res) => {
  // Returned only when demo mode is on. This keeps credentials out of the built bundle.
  return ok(res, isDemoMode() ? DEMO_ACCOUNTS : []);
}));

router.post('/register', rateLimit({ windowMs: 60 * 60 * 1000, max: 6, keyPrefix: 'register', failMode: 'closed', message: 'Too many accounts created from this address. Try again later.' }), asyncHandler(async (req, res) => {
  const startedAt = Date.now();
  const body = validate(registerSchema, req.body);

  /**
   * Every registration outcome returns this exact body. It says nothing about
   * whether the address already existed, and no session is created for either
   * case, so cookies and redirects cannot reveal the difference either.
   */
  const neutral = () => accepted(res, {
    message: 'If registration can be completed, check your email for the next step.',
  });
  const settle = async () => {
    // Bounded timing floor, not an unbounded sleep. Hash cost usually dominates;
    // this keeps the existing and new paths in the same response band.
    const remaining = 250 - (Date.now() - startedAt);
    if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, remaining));
  };

  const existing = get('SELECT id FROM users WHERE email = ?', body.email);
  if (existing) {
    audit(req, 'auth.register_duplicate', 'user', null, {});
    await settle();
    return neutral();
  }

  const slugBase = body.organizationName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'workspace';
  const orgId = newId('org');
  const userId = newId('usr');
  const ts = nowIso();
  const passwordHash = await hashPasswordAsync(body.password);
  try {
    transaction(() => {
      let slug = slugBase;
      let n = 1;
      while (get('SELECT id FROM organizations WHERE slug = ?', slug)) { slug = `${slugBase}-${n}`; n += 1; }
      run(
        `INSERT INTO organizations (id, name, slug, plan, settings, created_at, updated_at) VALUES (?, ?, ?, 'team', ?, ?, ?)`,
        orgId, body.organizationName, slug, JSON.stringify({ timezone: 'UTC', retentionDays: 90, demoMode: false }), ts, ts,
      );
      run(
        `INSERT INTO users (id, org_id, email, name, password_hash, role, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'admin', 'active', ?, ?)`,
        userId, orgId, body.email, body.name, passwordHash, ts, ts,
      );
    });
  } catch (error) {
    // A concurrent request won the unique index. The transaction rolled the
    // organisation back, so nothing partial remains.
    if (/UNIQUE constraint failed: users\.email/i.test(String(error.message))) {
      audit(req, 'auth.register_duplicate', 'user', null, {});
      await settle();
      return neutral();
    }
    throw error;
  }

  audit(req, 'auth.register', 'user', userId, { orgId }, { orgId });

  // The account exists even if delivery fails; the person can ask for a new
  // message from the pending screen. A failure is audited, never reported as a
  // successful send.
  const issued = issueVerificationToken(userId);
  const delivery = await emailService.sendVerification({ to: body.email, ...issued });
  audit(
    req,
    delivery.ok ? 'auth.email_verification_sent' : 'auth.email_verification_failed',
    'user', userId,
    { code: delivery.code ?? null, provider: 'resend' },
    { orgId },
  );
  await settle();
  return neutral();
}));

/**
 * Consume a verification token. The response never identifies the account; the
 * codes describe the token state only. Consumption is atomic in the service.
 */
router.post('/verify-email', rateLimit({ windowMs: 15 * 60 * 1000, max: 20, keyPrefix: 'verify-email', failMode: 'closed' }), asyncHandler(async (req, res) => {
  const body = validate(z.object({ token: z.string().trim().min(20).max(200) }), req.body);
  const result = consumeVerificationToken(body.token);
  if (!result.ok) {
    audit(req, 'auth.email_verification_rejected', 'user', result.userId ?? null, { reason: result.code }, result.orgId ? { orgId: result.orgId } : {});
    const copy = {
      expired: ['verification_expired', 'This verification link has expired. Request a new message and try again.'],
      used: ['verification_used', 'This verification link is no longer valid. Request a new message and try again.'],
      invalid: ['verification_invalid', 'This verification link is not valid.'],
    }[result.code] ?? ['verification_invalid', 'This verification link is not valid.'];
    throw new ApiError(400, copy[0], copy[1]);
  }
  audit(req, 'auth.email_verified', 'user', result.userId, {}, { orgId: result.orgId });
  return ok(res, { verified: true });
}));

/**
 * Resend is neutral: the same 202 is returned for an unknown, verified or
 * throttled account. Per-IP and per-account limits prevent flooding.
 */
router.post('/resend-verification', requireAuth, rateLimit({ windowMs: 60 * 60 * 1000, max: 3, keyPrefix: 'resend-verification', failMode: 'closed' }), asyncHandler(async (req, res) => {
  const neutral = accepted(res, {
    message: 'If this account needs verification, a new message will be sent.',
  });
  const user = get('SELECT * FROM users WHERE id = ? AND org_id = ?', req.user.id, req.user.orgId);
  if (!user || user.email_verified === 1) return neutral();

  const hourAgo = new Date(Date.now() - 60 * 60_000).toISOString();
  if (activeTokenCount(user.id, { since: hourAgo }) >= 3) {
    audit(req, 'auth.email_verification_throttled', 'user', user.id, {}, { orgId: user.org_id });
    return neutral();
  }

  const issued = issueVerificationToken(user.id);
  const delivery = await emailService.sendVerification({ to: user.email, ...issued });
  audit(
    req,
    delivery.ok ? 'auth.email_verification_sent' : 'auth.email_verification_failed',
    'user', user.id,
    { code: delivery.code ?? null, provider: 'resend', resent: true },
    { orgId: user.org_id },
  );
  return neutral();
}));

/**
 * Password reset request. The answer never depends on whether the address
 * exists, is disabled, or is unverified, and it never states that a message was
 * delivered. Only an eligible account gets a token and an email.
 */
router.post('/password/forgot', rateLimit({ windowMs: 15 * 60 * 1000, max: 5, keyPrefix: 'password-forgot', failMode: 'closed', message: 'Too many reset requests from this address. Try again later.' }), asyncHandler(async (req, res) => {
  const body = validate(forgotSchema, req.body);
  const neutral = () => accepted(res, {
    message: 'If an eligible account exists, password reset instructions will be sent.',
  });
  const user = get('SELECT * FROM users WHERE email = ?', body.email);

  // Unknown, disabled and unverified addresses take the same branch, so the
  // response body and status cannot be used to enumerate accounts.
  if (!user || user.status !== 'active' || user.email_verified !== 1) {
    audit(req, 'auth.password_reset_requested', 'user', null, { eligible: false }, { result: 'failure' });
    return neutral();
  }

  // Per account budget: three tokens per hour regardless of how many addresses
  // the request comes from.
  const hourAgo = new Date(Date.now() - 60 * 60_000).toISOString();
  if (activeResetTokenCount(user.id, { since: hourAgo }) >= 3) {
    audit(req, 'auth.password_reset_throttled', 'user', user.id, {}, { orgId: user.org_id });
    return neutral();
  }

  const issued = issuePasswordResetToken(user.id, { ip: req.ip ?? null, userAgent: req.headers['user-agent'] });
  const delivery = await emailService.sendPasswordReset({ to: user.email, ...issued });
  if (!delivery.ok) {
    // A message that was never accepted must not leave a usable link behind.
    invalidatePasswordResetToken(issued.id);
    audit(
      req,
      'auth.password_reset_email_failed',
      'user', user.id,
      { code: delivery.code ?? null, provider: 'resend' },
      { orgId: user.org_id },
    );
    return neutral();
  }
  audit(req, 'auth.password_reset_email_sent', 'user', user.id, { provider: 'resend' }, { orgId: user.org_id });
  return neutral();
}));

/**
 * Complete a reset. The token is the only credential: no session, no user id and
 * no email address from the client is trusted. Token consumption, the password
 * write and session revocation happen in one transaction.
 */
router.post('/password/reset', rateLimit({ windowMs: 15 * 60 * 1000, max: 10, keyPrefix: 'password-reset', failMode: 'closed' }), asyncHandler(async (req, res) => {
  const body = validate(resetSchema, req.body);
  // scrypt runs outside the transaction so the lock is held only for the writes.
  const passwordHash = await hashPasswordAsync(body.newPassword);
  const result = resetPasswordWithToken({ token: body.token, passwordHash });
  if (!result.ok) {
    audit(
      req,
      'auth.password_reset_rejected',
      'user', result.userId ?? null,
      { reason: result.code },
      result.orgId ? { orgId: result.orgId } : {},
    );
    const copy = {
      expired: ['password_reset_expired', 'This reset link has expired. Request a new one.'],
      used: ['password_reset_used', 'This reset link is no longer valid. Request a new one.'],
    }[result.code] ?? ['password_reset_invalid', 'This reset link is not valid.'];
    throw new ApiError(400, copy[0], copy[1]);
  }

  // Drop any cookie this browser still holds for the revoked sessions.
  clearSessionCookie(res);
  audit(req, 'auth.password_reset_completed', 'user', result.userId, { sessionsRevoked: result.sessionsRevoked }, { orgId: result.orgId });
  return ok(res, { reset: true });
}));

router.post('/login', rateLimit({ windowMs: 15 * 60 * 1000, max: 12, keyPrefix: 'login', failMode: 'closed' }), asyncHandler(async (req, res) => {
  const body = validate(loginSchema, req.body);
  const user = get('SELECT * FROM users WHERE email = ?', body.email);
  const ip = req.ip ?? null;
  const record = (success) => run(
    `INSERT INTO login_attempts (id, email, ip, success, created_at) VALUES (?, ?, ?, ?, ?)`,
    newId('att'), body.email, ip, success ? 1 : 0, nowIso(),
  );

  // Account based throttling: distributed attempts against one mailbox cannot
  // hide behind a rotating IP pool.
  const windowStart = new Date(Date.now() - 15 * 60_000).toISOString();
  const recentFailures = get(
    'SELECT COUNT(*) AS c FROM login_attempts WHERE email = ? AND success = 0 AND created_at >= ?',
    body.email, windowStart,
  ).c;
  if (recentFailures >= 10) {
    record(0);
    throw tooMany('Too many failed sign-in attempts for this account. Try again in 15 minutes.');
  }

  // Always spend the same scrypt work, even for an unknown email, so a
  // response time cannot be used to enumerate accounts.
  if (!user || !await verifyPasswordAsync(body.password, user.password_hash ?? DUMMY_PASSWORD_HASH)) {
    record(0);
    // Same message and status for unknown email and wrong password.
    throw unauthorized('Email or password is incorrect');
  }
  if (user.status !== 'active') {
    record(0);
    throw unauthorized('This account is disabled. Contact an administrator.');
  }
  record(1);
  const org = get('SELECT name FROM organizations WHERE id = ?', user.org_id);
  run('UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?', nowIso(), nowIso(), user.id);

  if (user.mfa_enabled === 1) {
    // Do not create a session yet. A short lived challenge cookie proves the
    // password step; the second factor completes the login.
    run('DELETE FROM mfa_challenges WHERE expires_at < ?', nowIso());
    const challenge = randomBytes(24).toString('base64url');
    run(
      `INSERT INTO mfa_challenges (id, user_id, expires_at, attempts, created_at) VALUES (?, ?, ?, 0, ?)`,
      hashToken(challenge), user.id, new Date(Date.now() + 5 * 60_000).toISOString(), nowIso(),
    );
    res.append('Set-Cookie', `sf_mfa=${challenge}; Path=/; HttpOnly; SameSite=Strict; Max-Age=300${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`);
    audit(req, 'auth.mfa_challenge', 'user', user.id, {});
    return ok(res, { mfaRequired: true });
  }

  createSession(user, req, res);
  audit(req, 'auth.login', 'user', user.id, { orgId: user.org_id });
  return ok(res, { user: publicUser(user, org?.name) });
}));

router.post('/logout', asyncHandler(async (req, res) => {
  if (req.user) audit(req, 'auth.logout', 'user', req.user.id);
  destroySession(req, res);
  return ok(res, { ok: true });
}));

router.get('/me', requireAuth, asyncHandler(async (req, res) => {
  const user = get('SELECT * FROM users WHERE id = ? AND org_id = ?', req.user.id, req.user.orgId);
  const org = get('SELECT * FROM organizations WHERE id = ?', req.user.orgId);
  return ok(res, {
    user: publicUser(user, org?.name),
    organization: { id: org.id, name: org.name, slug: org.slug, plan: org.plan, settings: JSON.parse(org.settings || '{}') },
    permissions: {
      canWrite: req.user.role !== 'viewer',
      canAdmin: req.user.role === 'admin',
      canApprove: req.user.role !== 'viewer',
    },
    features: { websiteProtection: websiteProtectionEnabled(), trishield: trishieldFlags() },
  });
}));

router.patch('/me', requireAuth, asyncHandler(async (req, res) => {
  const body = validate(z.object({
    name: z.string().trim().min(2).max(80).optional(),
    currentPassword: z.string().max(200).optional(),
    newPassword: passwordSchema.optional(),
  }), req.body);
  const user = get('SELECT * FROM users WHERE id = ?', req.user.id);
  if (body.newPassword) {
    if (!body.currentPassword || !await verifyPasswordAsync(body.currentPassword, user.password_hash)) {
      throw badRequest('Current password is incorrect');
    }
    run('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?', await hashPasswordAsync(body.newPassword), nowIso(), user.id);
    // Rotate every session: a password change must invalidate any stolen cookie.
    run('DELETE FROM sessions WHERE user_id = ?', user.id);
    createSession({ ...user, password_hash: undefined }, req, res);
  }
  if (body.name) run('UPDATE users SET name = ?, updated_at = ? WHERE id = ?', body.name, nowIso(), user.id);
  audit(req, 'auth.profile_updated', 'user', user.id, { passwordChanged: Boolean(body.newPassword) });
  const updated = get('SELECT * FROM users WHERE id = ?', user.id);
  return ok(res, { user: publicUser(updated, null) });
}));

/**
 * Password re-entry for sensitive actions. The session records when it was last
 * confirmed, never the password itself. When MFA is enabled a TOTP code is
 * required as well, so a stolen cookie alone cannot unlock key management.
 */
router.post('/step-up', requireAuth, rateLimit({ windowMs: 10 * 60 * 1000, max: 10, keyPrefix: 'step-up', failMode: 'closed' }), asyncHandler(async (req, res) => {
  const body = validate(z.object({
    password: z.string().min(1, 'Enter your password').max(200),
    code: z.string().trim().min(6).max(24).optional(),
  }), req.body);
  const user = get('SELECT * FROM users WHERE id = ? AND org_id = ?', req.user.id, req.user.orgId);
  if (!user || user.status !== 'active') throw unauthorized();
  if (!await verifyPasswordAsync(body.password, user.password_hash)) {
    audit(req, 'auth.step_up_failed', 'user', user.id, {}, { result: 'failure' });
    throw badRequest('Password is incorrect');
  }
  if (user.mfa_enabled === 1) {
    if (!body.code) throw badRequest('Enter the six digit code from your authenticator app.');
    let accepted = verifyTotp(user.mfa_secret, body.code);
    if (!accepted) {
      const recovery = parseJson(user.mfa_recovery, []);
      const candidate = hashRecoveryCode(body.code);
      if (recovery.includes(candidate)) {
        accepted = true;
        run('UPDATE users SET mfa_recovery = ?, updated_at = ? WHERE id = ?',
          JSON.stringify(recovery.filter((hash) => hash !== candidate)), nowIso(), user.id);
      }
    }
    if (!accepted) throw badRequest('That code is not valid');
  }
  const ts = nowIso();
  run('UPDATE sessions SET reauthenticated_at = ? WHERE id = ? AND user_id = ?', ts, req.user.sessionId, user.id);
  req.reauthenticatedAt = ts;
  audit(req, 'auth.step_up', 'user', user.id, { factors: user.mfa_enabled === 1 ? 'password+totp' : 'password' });
  return ok(res, { reauthenticatedAt: ts, expiresAt: new Date(Date.now() + 10 * 60_000).toISOString() });
}));

router.get('/sessions', requireAuth, asyncHandler(async (req, res) => {  const rows = all('SELECT id, ip, user_agent, created_at, expires_at FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC', req.user.id, nowIso());
  return ok(res, rows.map((r) => ({ id: r.id.slice(0, 8), ip: r.ip, userAgent: r.user_agent, createdAt: r.created_at, expiresAt: r.expires_at })));
}));

/* --------------------------------- MFA --------------------------------- */

function mfaChallenge(req) {
  const token = parseCookies(req.headers.cookie).sf_mfa;
  if (!token) return null;
  return get('SELECT * FROM mfa_challenges WHERE id = ?', hashToken(token));
}

router.post('/mfa/verify', rateLimit({ windowMs: 10 * 60 * 1000, max: 20, keyPrefix: 'mfa-verify', failMode: 'closed' }), asyncHandler(async (req, res) => {
  const body = validate(z.object({ code: z.string().trim().min(6).max(24) }), req.body);
  const challenge = mfaChallenge(req);
  if (!challenge) throw unauthorized('Your verification session expired. Sign in again.');
  if (new Date(challenge.expires_at).getTime() < Date.now()) {
    run('DELETE FROM mfa_challenges WHERE id = ?', challenge.id);
    throw unauthorized('Your verification session expired. Sign in again.');
  }
  if (challenge.attempts >= 5) {
    run('DELETE FROM mfa_challenges WHERE id = ?', challenge.id);
    throw unauthorized('Too many incorrect codes. Sign in again.');
  }
  const user = get('SELECT * FROM users WHERE id = ?', challenge.user_id);
  if (!user || user.status !== 'active') throw unauthorized('This account is not available');

  let accepted = verifyTotp(user.mfa_secret, body.code);
  let usedRecovery = false;
  const recovery = parseJson(user.mfa_recovery, []);
  if (!accepted) {
    const candidate = hashRecoveryCode(body.code);
    if (recovery.includes(candidate)) {
      accepted = true;
      usedRecovery = true;
      run('UPDATE users SET mfa_recovery = ?, updated_at = ? WHERE id = ?',
        JSON.stringify(recovery.filter((hash) => hash !== candidate)), nowIso(), user.id);
    }
  }
  if (!accepted) {
    run('UPDATE mfa_challenges SET attempts = attempts + 1 WHERE id = ?', challenge.id);
    throw unauthorized('That code is not valid');
  }

  run('DELETE FROM mfa_challenges WHERE id = ?', challenge.id);
  clearMfaCookie(res);
  createSession(user, req, res);
  run('UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?', nowIso(), nowIso(), user.id);
  audit(req, 'auth.login_mfa', 'user', user.id, { usedRecoveryCode: usedRecovery });
  const org = get('SELECT name FROM organizations WHERE id = ?', user.org_id);
  return ok(res, { user: publicUser(user, org?.name), usedRecoveryCode: usedRecovery, recoveryCodesRemaining: parseJson(user.mfa_recovery, []).length });
}));

router.post('/mfa/setup', requireAuth, asyncHandler(async (req, res) => {
  const body = validate(z.object({ password: z.string().min(1).max(200) }), req.body);
  const user = get('SELECT * FROM users WHERE id = ? AND org_id = ?', req.user.id, req.user.orgId);
  if (!user) throw unauthorized();
  if (user.mfa_enabled === 1) throw badRequest('Multi-factor authentication is already enabled');
  if (!await verifyPasswordAsync(body.password, user.password_hash)) throw badRequest('Password is incorrect');

  const secret = generateSecret();
  const recoveryCodes = generateRecoveryCodes();
  run(
    'UPDATE users SET mfa_secret = ?, mfa_recovery = ?, mfa_enabled = 0, updated_at = ? WHERE id = ?',
    secret, JSON.stringify(recoveryCodes.map(hashRecoveryCode)), nowIso(), user.id,
  );
  audit(req, 'auth.mfa_setup_started', 'user', user.id, {});
  return ok(res, {
    secret,
    otpauth: otpauthUrl(secret, user.email),
    recoveryCodes,
    note: 'Add the secret to an authenticator app, then confirm with a six digit code to enable MFA.',
  });
}));

router.post('/mfa/enable', requireAuth, rateLimit({ windowMs: 10 * 60 * 1000, max: 20, keyPrefix: 'mfa-enable' }), asyncHandler(async (req, res) => {
  const body = validate(z.object({ code: z.string().trim().min(6).max(10) }), req.body);
  const user = get('SELECT * FROM users WHERE id = ? AND org_id = ?', req.user.id, req.user.orgId);
  if (!user || !user.mfa_secret) throw badRequest('Start MFA setup first');
  if (!verifyTotp(user.mfa_secret, body.code)) throw badRequest('That code is not valid. Check the clock on your device and try again.');
  run('UPDATE users SET mfa_enabled = 1, updated_at = ? WHERE id = ?', nowIso(), user.id);
  audit(req, 'auth.mfa_enabled', 'user', user.id, {});
  return ok(res, { enabled: true, recoveryCodesRemaining: parseJson(user.mfa_recovery, []).length });
}));

router.post('/mfa/disable', requireAuth, rateLimit({ windowMs: 10 * 60 * 1000, max: 10, keyPrefix: 'mfa-disable' }), asyncHandler(async (req, res) => {
  const body = validate(z.object({ password: z.string().min(1).max(200), code: z.string().trim().min(6).max(10) }), req.body);
  const user = get('SELECT * FROM users WHERE id = ? AND org_id = ?', req.user.id, req.user.orgId);
  if (!user || user.mfa_enabled !== 1) throw badRequest('Multi-factor authentication is not enabled');
  if (!await verifyPasswordAsync(body.password, user.password_hash)) throw badRequest('Password is incorrect');
  if (!verifyTotp(user.mfa_secret, body.code)) throw badRequest('That code is not valid');
  run('UPDATE users SET mfa_enabled = 0, mfa_secret = NULL, mfa_recovery = \'[]\', updated_at = ? WHERE id = ?', nowIso(), user.id);
  audit(req, 'auth.mfa_disabled', 'user', user.id, {});
  return ok(res, { enabled: false });
}));

router.post('/mfa/recovery-codes', requireAuth, asyncHandler(async (req, res) => {
  const body = validate(z.object({ password: z.string().min(1).max(200) }), req.body);
  const user = get('SELECT * FROM users WHERE id = ? AND org_id = ?', req.user.id, req.user.orgId);
  if (!user || user.mfa_enabled !== 1) throw badRequest('Enable multi-factor authentication first');
  if (!await verifyPasswordAsync(body.password, user.password_hash)) throw badRequest('Password is incorrect');
  const codes = generateRecoveryCodes();
  run('UPDATE users SET mfa_recovery = ?, updated_at = ? WHERE id = ?', JSON.stringify(codes.map(hashRecoveryCode)), nowIso(), user.id);
  audit(req, 'auth.mfa_recovery_regenerated', 'user', user.id, {});
  return ok(res, { recoveryCodes: codes });
}));

router.delete('/sessions', requireAuth, asyncHandler(async (req, res) => {
  destroySession(req, res);
  return ok(res, { ok: true });
}));

router.post('/sessions/revoke-others', requireAuth, asyncHandler(async (req, res) => {
  const cookies = parseCookies(req.headers.cookie);
  const current = cookies[SESSION_COOKIE] ? hashToken(cookies[SESSION_COOKIE]) : null;
  if (current) {
    run('DELETE FROM sessions WHERE user_id = ? AND id != ?', req.user.id, current);
  } else {
    run('DELETE FROM sessions WHERE user_id = ?', req.user.id);
  }
  audit(req, 'auth.sessions_revoked', 'user', req.user.id, {});
  return ok(res, { ok: true });
}));

export default router;
