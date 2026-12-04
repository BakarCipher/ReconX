import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, ArrowRight, CheckCircle2, Eye, EyeOff, KeyRound, LoaderCircle, Mail, ShieldCheck, UserPlus } from 'lucide-react'
import { motion } from 'motion/react'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { api } from './api'
import {
  deliveryMessage, passwordHint, passwordStrength, safeReturn, type Delivery, type SessionUser,
  useAuthOptions, validEmail, validFullName, validUsername,
} from './account-api'
import { Blueprint } from './landing'
import { Brand, Button, ErrorMessage, Modal } from './ui'

export function PasswordField({ name, label, autocomplete, feedback = false }:
  { name: string; label: string; autocomplete: 'current-password' | 'new-password'; feedback?: boolean }) {
  const [visible, setVisible] = useState(false)
  const [value, setValue] = useState('')
  const strength = passwordStrength(value)
  return <div className="password-field">
    <label>{label}<span className="password-control"><input required maxLength={256} name={name}
      value={value} onChange={event => setValue(event.target.value)} type={visible ? 'text' : 'password'}
      autoComplete={autocomplete} aria-describedby={feedback ? name + '-strength' : undefined} />
      <button className="icon-button" type="button" aria-label={(visible ? 'Hide ' : 'Show ') + label.toLowerCase()}
        aria-pressed={visible} onClick={() => setVisible(!visible)}>{visible ? <EyeOff size={17} /> : <Eye size={17} />}</button>
    </span></label>
    {feedback && <div className="strength" id={name + '-strength'}>
      <div className="strength-bars" data-score={strength.score} aria-hidden="true">{[1, 2, 3, 4].map(step =>
        <i key={step} data-filled={step <= strength.score} />)}</div>
      <small><strong>{strength.label}</strong> · {passwordHint}</small>
    </div>}
  </div>
}

function AuthFrame({ title, description, eyebrow, children }: { title: string; description: string; eyebrow: string; children: ReactNode }) {
  return <main className="access-layout">
    <section className="access-brand" aria-label="About ReconX">
      <Brand />
      <div className="access-brand-body">
        <div className="eyebrow"><i /> AUTHORIZED NETWORK INTELLIGENCE</div>
        <div className="access-wordmark"><small>BAKARCIPHER</small><strong>RECON<span>X</span></strong></div>
        <p>Discover. Analyze. Map. Secure.</p>
        <Blueprint />
      </div>
      <div className="access-brand-foot"><ShieldCheck size={15} /> PRIVATE WORKSPACE ACCESS</div>
    </section>
    <section className="access-form-side">
      <Link to="/" className="access-back text-link"><ArrowLeft size={15} /> Product overview</Link>
      <motion.div className="access-form-card" initial={{ opacity: 0, y: 9 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: .24 }}>
        <div className="eyebrow">{eyebrow}</div><h1>{title}</h1><p className="access-intro">{description}</p>{children}
      </motion.div>
      <div className="access-form-foot"><span>Created by <a href="https://www.linkedin.com/in/bakarcipher/">BakarCipher</a></span><span>Authorized assessments only</span></div>
    </section>
  </main>
}

export function Success({ title, children }: { title: string; children: ReactNode }) {
  return <div className="access-success" role="status"><CheckCircle2 size={22} /><div><strong>{title}</strong>{children}</div></div>
}

function Submit({ busy, label, busyLabel, disabled }: { busy: boolean; label: string; busyLabel: string; disabled?: boolean }) {
  return <Button type="submit" disabled={busy || disabled} className="access-submit">
    {busy ? busyLabel : label}{busy ? <LoaderCircle size={17} className="spin" /> : <ArrowRight size={17} />}
  </Button>
}

function Login() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const options = useAuthOptions()
  const login = useMutation({
    mutationFn: (form: { identifier: string; password: string; remember: boolean }) => api<SessionUser>('/login', form),
    onSuccess: user => {
      queryClient.clear()
      queryClient.setQueryData(['session'], user)
      navigate(safeReturn(params.get('returnTo')), { replace: true })
    },
  })
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    login.mutate({ identifier: String(form.get('identifier')).trim(), password: String(form.get('password')), remember: form.has('remember') })
  }
  return <AuthFrame title="Sign in to ReconX" description="Open your reconnaissance workspace and review your assessment activity."
    eyebrow="ACCOUNT ACCESS / SIGN IN">
    {params.has('updated') && <Success title="Password updated"><p>Sign in using your new password.</p></Success>}
    <form onSubmit={submit} className="form-stack access-form">
      <label>Email or username<input name="identifier" required minLength={3} maxLength={254} autoComplete="username" placeholder="Enter your email or username" /></label>
      <PasswordField label="Password" name="password" autocomplete="current-password" />
      <div className="access-row"><label className="check"><input type="checkbox" name="remember" /> Remember me</label>
        <Link className="text-link" to="/forgot-password">Forgot password?</Link></div>
      <ErrorMessage error={login.error} />
      <Submit busy={login.isPending} label="Sign in" busyLabel="Signing in…" />
    </form>
    {options.data?.registration_enabled !== false && <p className="access-switch">New to ReconX? <Link className="text-link" to="/register">Create an account <UserPlus size={14} /></Link></p>}
  </AuthFrame>
}

function Register() {
  const [validation, setValidation] = useState('')
  const [terms, setTerms] = useState(false)
  const options = useAuthOptions()
  const register = useMutation({
    mutationFn: (form: unknown) => api<{ username: string; delivery: Delivery }>('/register', form),
  })
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const payload = {
      full_name: String(form.get('full_name')).trim(), username: String(form.get('username')).trim(),
      email: String(form.get('email')).trim(), password: String(form.get('password')),
      confirm_password: String(form.get('confirm_password')), accept_terms: form.has('accept_terms'),
    }
    const error = !validFullName(payload.full_name) ? 'Enter your full name.' :
      !validUsername(payload.username) ? 'Use 3–64 letters, digits, periods, hyphens, or underscores for your username.' :
      !validEmail(payload.email) ? 'Enter a valid email address.' : !passwordStrength(payload.password).valid ? passwordHint :
      payload.confirm_password !== payload.password ? 'Passwords do not match.' : !payload.accept_terms ? 'Accept the terms to continue.' : ''
    setValidation(error)
    if (!error) register.mutate(payload)
  }
  return <AuthFrame title="Create your ReconX account" description="Start discovering and securing your authorized networks."
    eyebrow="ACCOUNT ACCESS / REGISTRATION">
    {register.data ? <div className="stack">
      <Success title="Your account is ready"><p>{deliveryMessage(register.data.delivery)}</p></Success>
      <Button asChild><Link to="/login">Continue to sign in <ArrowRight size={17} /></Link></Button>
    </div> : options.data?.registration_enabled === false ? <ErrorMessage error="Registration is closed. Contact your workspace administrator." /> :
      <form className="form-stack access-form" onSubmit={submit}>
        <div className="form-grid">
          <label>Full name<input name="full_name" required minLength={2} maxLength={100} autoComplete="name" placeholder="Your full name" /></label>
          <label>Username<input name="username" required minLength={3} maxLength={64} autoComplete="username" placeholder="Choose a username" /></label>
        </div>
        <label>Email address<input name="email" type="email" required maxLength={254} autoComplete="email" placeholder="you@example.com" /></label>
        <PasswordField label="Password" name="password" autocomplete="new-password" feedback />
        <PasswordField label="Confirm password" name="confirm_password" autocomplete="new-password" />
        <div className="access-terms"><label className="check"><input type="checkbox" name="accept_terms" required /> I accept the Terms of Service.</label>
          <button type="button" className="text-link" onClick={() => setTerms(true)}>Read terms</button></div>
        <ErrorMessage error={validation || register.error} />
        <Submit busy={register.isPending} label="Create account" busyLabel="Creating account…" />
      </form>}
    <p className="access-switch">Already registered? <Link className="text-link" to="/login">Sign in <ArrowRight size={14} /></Link></p>
    <Modal open={terms} onOpenChange={setTerms} title="Terms of Service" description="Authorized network assessment">
      <div className="stack muted"><p>Use ReconX only for networks and systems you own or have explicit permission to assess. Follow the authorization scope and applicable rules for each assessment.</p>
        <p>Keep your credentials and reports private. The workspace records account and scan activity for security and accountability.</p>
        <Button onClick={() => setTerms(false)}>Close terms</Button></div>
    </Modal>
  </AuthFrame>
}

function Forgot() {
  const [error, setError] = useState('')
  const forgot = useMutation({ mutationFn: (email: string) => api<{ delivery: Delivery }>('/forgot-password', { email }) })
  return <AuthFrame title="Reset your password" description="Enter the email address associated with your ReconX account."
    eyebrow="ACCOUNT RECOVERY / REQUEST LINK">
    {forgot.data ? <Success title="Request received"><p>If an eligible account matches, a reset link will be prepared.
      {forgot.data.delivery === 'local' && ' Local development mode uses the private server outbox.'}</p></Success> :
      <form className="form-stack access-form" onSubmit={event => {
        event.preventDefault()
        const email = String(new FormData(event.currentTarget).get('email')).trim()
        setError(validEmail(email) ? '' : 'Enter a valid email address.')
        if (validEmail(email)) forgot.mutate(email)
      }}>
        <label>Email address<input name="email" type="email" required maxLength={254} autoComplete="email" /></label>
        <ErrorMessage error={error || forgot.error} />
        <Submit busy={forgot.isPending} label="Request reset link" busyLabel="Requesting link…" />
      </form>}
    <p className="access-switch"><Link className="text-link" to="/login"><ArrowLeft size={15} /> Back to sign in</Link></p>
  </AuthFrame>
}

function useLinkToken() {
  const [token] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get('token') ?? '')
  useEffect(() => {
    if (window.location.hash) window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search)
  }, [])
  return /^[a-zA-Z0-9_-]{43}$/.test(token) ? token : ''
}

function Reset() {
  const token = useLinkToken()
  const [error, setError] = useState('')
  const client = useQueryClient()
  const reset = useMutation({ mutationFn: (form: unknown) => api('/reset-password', form), onSuccess: () => client.clear() })
  return <AuthFrame title="Choose a new password" description="Set a strong password to protect your workspace. Existing sessions will be revoked."
    eyebrow="ACCOUNT RECOVERY / NEW PASSWORD">
    {reset.isSuccess ? <Success title="Password reset complete"><p><Link className="text-link" to="/login">Sign in with your new password <ArrowRight size={14} /></Link></p></Success> :
      token ? <form className="form-stack access-form" onSubmit={event => {
        event.preventDefault()
        const form = new FormData(event.currentTarget)
        const password = String(form.get('password')), confirm_password = String(form.get('confirm_password'))
        const message = !passwordStrength(password).valid ? passwordHint : password !== confirm_password ? 'Passwords do not match.' : ''
        setError(message)
        if (!message) reset.mutate({ token, password, confirm_password })
      }}>
        <PasswordField label="New password" name="password" autocomplete="new-password" feedback />
        <PasswordField label="Confirm new password" name="confirm_password" autocomplete="new-password" />
        <ErrorMessage error={error || reset.error} />
        <Submit busy={reset.isPending} label="Reset password" busyLabel="Resetting password…" />
      </form> : <ErrorMessage error="This reset link is missing or incomplete." />}
    {!reset.isSuccess && <p className="access-switch"><Link className="text-link" to="/forgot-password"><KeyRound size={15} /> Request a new reset link</Link></p>}
  </AuthFrame>
}

function VerifyEmail() {
  const token = useLinkToken()
  const client = useQueryClient()
  const verify = useMutation({ mutationFn: () => api<{ email_changed: boolean }>('/email/verify', { token }), onSuccess: data => {
    if (data.email_changed) client.clear()
    else client.invalidateQueries({ queryKey: ['session'] })
  } })
  return <AuthFrame title="Verify your email" description="Confirm that this address belongs to you to unlock authorized scanning."
    eyebrow="ACCOUNT ACCESS / EMAIL CONFIRMATION">
    {verify.isSuccess ? <Success title="Email verified"><p>{verify.data.email_changed ? 'Your new address is active. Sign in again to continue.' : 'Your email address is confirmed.'}</p></Success> :
      token ? <div className="stack"><ErrorMessage error={verify.error} />
        <Button disabled={verify.isPending} onClick={() => verify.mutate()}><Mail size={17} />{verify.isPending ? 'Verifying…' : 'Verify email address'}</Button>
      </div> : <ErrorMessage error="This verification link is missing or incomplete." />}
    <p className="access-switch"><Link className="text-link" to={verify.isSuccess && !verify.data.email_changed ? '/dashboard' : '/login'}>
      {verify.isSuccess && !verify.data.email_changed ? 'Open workspace' : 'Go to sign in'} <ArrowRight size={14} /></Link></p>
  </AuthFrame>
}

export default function AuthPages() {
  const { pathname } = useLocation()
  const Page = { '/register': Register, '/forgot-password': Forgot, '/reset-password': Reset, '/verify-email': VerifyEmail }[pathname] ?? Login
  return <Page key={pathname} />
}

