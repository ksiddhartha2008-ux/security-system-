import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { ArrowRight, Info, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import './landing.css';

/** Inline links keep an underline so they are distinguishable without colour. */
const LINK_STYLE = { color: 'var(--color-mint-bright)', textDecoration: 'underline' } as const;

function useTitle(title: string) {
  useEffect(() => {
    document.title = `${title} · SecureFlow AI`;
  }, [title]);
}

function RecoveryShell({ title, subtitle, children }: { title: string; subtitle: string; children: React.ReactNode }) {
  return (
    <main className="login-page">
      <div className="login-panel">
        <div className="login-brand">
          <span className="login-logo" aria-hidden="true"><ShieldCheck size={22} /></span>
          <div>
            <h1>SecureFlow AI</h1>
            <p>{subtitle}</p>
          </div>
        </div>
        <h2 className="recovery-title">{title}</h2>
        {children}
      </div>
    </main>
  );
}

/**
 * Request a reset link. The confirmation is identical for every address: the
 * server never reveals whether an account exists, is disabled or is unverified.
 */
export function ForgotPasswordPage() {
  useTitle('Reset password');
  const [email, setEmail] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const value = email.trim();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value)) {
      setError('Enter a valid email address');
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await api.post('/auth/password/forgot', { email: value });
      setSent(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'The request could not be sent. Try again.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <RecoveryShell title="Reset your password" subtitle="Account recovery">
      {sent ? (
        <div className="login-demo-note" role="status">
          <Info size={18} aria-hidden="true" />
          <div>
            <p className="login-note-title">Check your email</p>
            <p>
              If an eligible account exists, password reset instructions will be sent.
              The link expires in 30 minutes and works once.
            </p>
          </div>
        </div>
      ) : (
        <p className="small muted">
          Enter the address you sign in with. A single use link that expires in 30 minutes will be sent if the account
          can recover its password.
        </p>
      )}

      {!sent && (
        <form onSubmit={submit} className="stack" noValidate>
          {error && <div className="error-box" role="alert">{error}</div>}
          <div className="field">
            <label className="label" htmlFor="forgot-email">Work email</label>
            <input id="forgot-email" className="input" type="email" autoComplete="email" value={email}
              onChange={(event) => setEmail(event.target.value)} placeholder="you@company.com" required />
          </div>
          <button className="btn btn-primary btn-lg btn-block" type="submit" disabled={busy}>
            {busy ? 'Sending…' : <>Send reset link <ArrowRight size={15} aria-hidden="true" /></>}
          </button>
        </form>
      )}

      <p className="small muted">
        {sent ? (
          <>Nothing arrived? Wait a minute, then <button className="link-button" type="button" onClick={() => setSent(false)}>try again</button>.</>
        ) : (
          <>Remembered it? <Link to="/login" style={LINK_STYLE}>Sign in</Link>.</>
        )}
      </p>
      {sent && <p className="small muted"><Link to="/login" style={LINK_STYLE}>Back to sign in</Link></p>}
      <p className="tiny faint">
        Password recovery never asks for your password by email. If you did not request this, ignore the message.
      </p>
    </RecoveryShell>
  );
}

type ResetState = 'idle' | 'working' | 'done' | 'failed';

/**
 * Choose a new password with the token from the link. The token is read once,
 * held in memory only, and removed from the address bar so it does not linger in
 * history, screenshots or a shared link.
 */
export function ResetPasswordPage() {
  useTitle('Choose a new password');
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [token, setToken] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [state, setState] = useState<ResetState>('idle');

  useEffect(() => {
    const value = params.get('token') ?? '';
    setToken(value);
    if (value && typeof window !== 'undefined') {
      window.history.replaceState({}, '', '/reset-password');
    }
  }, [params]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (password.length < 10) { setError('Use at least 10 characters'); return; }
    if (password !== confirm) { setError('The two passwords do not match'); return; }
    setError(null);
    setState('working');
    try {
      await api.post('/auth/password/reset', { token, newPassword: password });
      setPassword('');
      setConfirm('');
      setState('done');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'The password could not be changed. Try again.');
      setState('failed');
    }
  };

  if (!token) {
    return (
      <RecoveryShell title="Choose a new password" subtitle="Account recovery">
        <div className="login-demo-note" role="status">
          <Info size={18} aria-hidden="true" />
          <div>
            <p className="login-note-title">Link not accepted</p>
            <p>This password reset link is not valid. Request a new one to continue.</p>
          </div>
        </div>
        <p className="small muted"><Link to="/forgot-password" style={LINK_STYLE}>Request a new link</Link></p>
        <p className="small muted"><Link to="/login" style={LINK_STYLE}>Back to sign in</Link></p>
      </RecoveryShell>
    );
  }

  if (state === 'done') {
    return (
      <RecoveryShell title="Password changed" subtitle="Account recovery">
        <div className="login-demo-note" role="status">
          <Info size={18} aria-hidden="true" />
          <div>
            <p className="login-note-title">Password changed</p>
            <p>Every existing session was signed out. Sign in with the new password to continue.</p>
          </div>
        </div>
        <button className="btn btn-primary btn-lg btn-block" type="button" onClick={() => navigate('/login', { replace: true })}>
          Sign in <ArrowRight size={15} aria-hidden="true" />
        </button>
        <p className="tiny faint">If you did not make this change, contact an administrator immediately.</p>
      </RecoveryShell>
    );
  }

  return (
    <RecoveryShell title="Choose a new password" subtitle="Account recovery">
      <p className="small muted">
        Use at least 10 characters. Changing the password signs out every existing session, including any device you do
        not recognise.
      </p>
      <form onSubmit={submit} className="stack" noValidate>
        {error && <div className="error-box" role="alert">{error}</div>}
        <div className="field">
          <label className="label" htmlFor="new-password">New password</label>
          <input id="new-password" className="input" type="password" autoComplete="new-password" value={password}
            onChange={(event) => setPassword(event.target.value)} required />
        </div>
        <div className="field">
          <label className="label" htmlFor="confirm-password">Confirm new password</label>
          <input id="confirm-password" className="input" type="password" autoComplete="new-password" value={confirm}
            onChange={(event) => setConfirm(event.target.value)} required />
        </div>
        <button className="btn btn-primary btn-lg btn-block" type="submit" disabled={state === 'working'}>
          {state === 'working' ? 'Saving…' : <>Set new password <ArrowRight size={15} aria-hidden="true" /></>}
        </button>
      </form>
      <p className="small muted"><Link to="/login" style={LINK_STYLE}>Back to sign in</Link></p>
      <p className="tiny faint">The reset link works once. If it expires, request a new one from the sign in page.</p>
    </RecoveryShell>
  );
}
