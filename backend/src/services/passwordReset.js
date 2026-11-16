import { createHash, randomBytes } from 'node:crypto';
import { get, run, newId, nowIso, transaction } from '../db.js';

const TTL_MS = 30 * 60 * 1000;
const hashToken = (token) => createHash('sha256').update(String(token)).digest('hex');

/**
 * Issue a reset token for an account. Only the SHA-256 hash is stored. Any
 * earlier unused token is revoked in the same transaction, so an account never
 * holds more than one usable link.
 */
export function issuePasswordResetToken(userId, { ip = null, userAgent = null, now = Date.now() } = {}) {
  const token = randomBytes(32).toString('base64url');
  const ts = nowIso();
  const expiresAt = new Date(now + TTL_MS).toISOString();
  const id = newId('prt');
  transaction(() => {
    run('UPDATE password_reset_tokens SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL', ts, userId);
    run(
      `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, consumed_at, requested_ip, requested_ua, created_at)
       VALUES (?, ?, ?, ?, NULL, ?, ?, ?)`,
      id, userId, hashToken(token), expiresAt, ip, String(userAgent ?? '').slice(0, 255) || null, ts,
    );
  });
  return { id, token, expiresAt };
}

/**
 * Drop a token that was issued but could not be delivered. The account is left
 * untouched: a provider failure must never lock anyone out.
 */
export function invalidatePasswordResetToken(id) {
  run('UPDATE password_reset_tokens SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL', nowIso(), id);
}

export function activeResetTokenCount(userId, { since } = {}) {
  if (since) return get('SELECT COUNT(*) AS c FROM password_reset_tokens WHERE user_id = ? AND created_at >= ?', userId, since).c;
  return get('SELECT COUNT(*) AS c FROM password_reset_tokens WHERE user_id = ? AND consumed_at IS NULL', userId).c;
}

/**
 * Consume a token and change the password in one transaction. Token consumption,
 * the password write and session revocation either all happen or none do:
 * a failure cannot leave the token spent while the password is unchanged.
 */
export function resetPasswordWithToken({ token, passwordHash, now = Date.now() }) {
  const hash = hashToken(token);
  return transaction(() => {
    const row = get('SELECT * FROM password_reset_tokens WHERE token_hash = ?', hash);
    if (!row) return { ok: false, code: 'invalid' };
    const user = get('SELECT id, org_id, email, status FROM users WHERE id = ?', row.user_id);
    if (!user) return { ok: false, code: 'invalid' };
    if (row.consumed_at) return { ok: false, code: 'used', userId: user.id, orgId: user.org_id };
    if (new Date(row.expires_at).getTime() <= now) return { ok: false, code: 'expired', userId: user.id, orgId: user.org_id };
    if (user.status !== 'active') return { ok: false, code: 'inactive', userId: user.id, orgId: user.org_id };

    const ts = nowIso();
    const consumed = run(
      'UPDATE password_reset_tokens SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL',
      ts, row.id,
    );
    if (!consumed.changes) return { ok: false, code: 'used', userId: user.id, orgId: user.org_id };

    run('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?', passwordHash, ts, user.id);
    // Every session dies with the old password, including the one an attacker
    // may already hold. The person signs in again with the new secret.
    const revoked = run('DELETE FROM sessions WHERE user_id = ?', user.id);
    return { ok: true, userId: user.id, orgId: user.org_id, email: user.email, sessionsRevoked: revoked.changes ?? 0 };
  });
}
