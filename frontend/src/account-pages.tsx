import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound, LogOut, Mail, ShieldCheck, UserRound } from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'
import { api } from './api'
import {
  deliveryMessage, passwordHint, passwordStrength, type Account, type AuthEvent, type Delivery,
  useSession, validEmail, validFullName, validUsername,
} from './account-api'
import { PasswordField, Success } from './auth-pages'
import { date } from './domain'
import { Badge, Button, Empty, ErrorMessage, Heading, Loading, Modal, Panel, Table } from './ui'

function accountDate(value: string | null) { return value ? date(value) : 'Not recorded' }
function eventName(value: string) { return value.replaceAll('_', ' ') }

function AccountTabs() {
  return <nav className="account-tabs" aria-label="Account settings">
    <Button variant="outline" asChild><Link to="/settings/profile"><UserRound size={16} /> Profile</Link></Button>
    <Button variant="outline" asChild><Link to="/settings/security"><ShieldCheck size={16} /> Security</Link></Button>
  </nav>
}

export function Profile() {
  const client = useQueryClient()
  const [validation, setValidation] = useState('')
  const [emailError, setEmailError] = useState('')
  const account = useQuery({ queryKey: ['account-profile'], queryFn: () => api<Account>('/account/profile') })
  const update = useMutation({ mutationFn: (payload: { full_name: string; username: string }) => api<Account>('/account/profile', payload),
    onSuccess: result => {
      client.setQueryData(['account-profile'], result)
      client.invalidateQueries({ queryKey: ['session'] })
    } })
  const email = useMutation({ mutationFn: (payload: { email: string; current_password: string }) =>
    api<{ delivery: Delivery }>('/account/email', payload) })
  const resend = useMutation({ mutationFn: () => api<{ delivery: Delivery }>('/email/resend', {}) })
  const data = account.data
  return <>
    <Heading eyebrow="ACCOUNT / PROFILE" title="Profile" description="Manage your identity and verified contact address." action={<AccountTabs />} />
    <ErrorMessage error={account.error} />{account.isPending && <Loading />}
    {data && <>
      <Panel title="Profile information" subtitle="Your username is used to sign in and appears in the workspace.">
        <form key={data.username + data.full_name} className="panel-body form-stack" onSubmit={event => {
          event.preventDefault()
          const form = new FormData(event.currentTarget)
          const full_name = String(form.get('full_name')).trim(), username = String(form.get('username')).trim()
          const error = !validFullName(full_name) ? 'Enter your full name.' : !validUsername(username) ? 'Enter a valid username.' : ''
          setValidation(error)
          if (!error) update.mutate({ full_name, username })
        }}>
          <div className="form-grid"><label>Full name<input name="full_name" defaultValue={data.full_name ?? ''} required maxLength={100} autoComplete="name" /></label>
            <label>Username<input name="username" defaultValue={data.username} required maxLength={64} autoComplete="username" /></label></div>
          <dl className="facts"><div><dt>Role</dt><dd><Badge value={data.role} /></dd></div><div><dt>Account created</dt><dd>{accountDate(data.created_at)}</dd></div></dl>
          <ErrorMessage error={validation || update.error} />
          {update.isSuccess && <Success title="Profile saved"><p>Your profile information was updated.</p></Success>}
          <Button type="submit" disabled={update.isPending}>{update.isPending ? 'Saving…' : 'Save profile'}</Button>
        </form>
      </Panel>
      <Panel title="Email address" subtitle="A new address takes effect after verification.">
        <div className="panel-body stack">
          <dl className="facts"><div><dt>Current email</dt><dd>{data.email ?? 'No email configured'}</dd></div>
            <div><dt>Verification</dt><dd><Badge value={data.email_verified_at ? 'verified' : data.email ? 'pending' : 'local account'} /></dd></div></dl>
          {data.email && !data.email_verified_at && <div className="stack">
            <Button variant="outline" disabled={resend.isPending} onClick={() => resend.mutate()}><Mail size={16} /> {resend.isPending ? 'Requesting…' : 'Resend verification'}</Button>
            <ErrorMessage error={resend.error} />
            {resend.data && <div className="notice" role="status">{deliveryMessage(resend.data.delivery)}</div>}
          </div>}
          <form className="form-stack" key={email.submittedAt && email.isSuccess ? email.submittedAt : 'email'} onSubmit={event => {
            event.preventDefault()
            const form = new FormData(event.currentTarget)
            const address = String(form.get('email')).trim()
            setEmailError(validEmail(address) ? '' : 'Enter a valid email address.')
            if (validEmail(address)) email.mutate({ email: address, current_password: String(form.get('current_password')) })
          }}>
            <div className="form-grid"><label>New email address<input name="email" type="email" required maxLength={254} autoComplete="email" /></label>
              <PasswordField label="Current password" name="current_password" autocomplete="current-password" /></div>
            <ErrorMessage error={emailError || email.error} />
            {email.data && <div className="notice" role="status">{deliveryMessage(email.data.delivery)}</div>}
            <Button type="submit" disabled={email.isPending}>{email.isPending ? 'Requesting…' : 'Request email change'}</Button>
          </form>
        </div>
      </Panel>
    </>}
  </>
}

type SessionRow = { public_id: string; created_at: string | null; expires: number; agent: string | null; client: string | null; current: boolean }
type Security = { sessions: SessionRow[]; events: AuthEvent[]; delivery: Delivery }

export function SecuritySettings() {
  const client = useQueryClient()
  const navigate = useNavigate()
  const [confirm, setConfirm] = useState<{ id: string; label: string }>()
  const [validation, setValidation] = useState('')
  const security = useQuery({ queryKey: ['account-security'], queryFn: () => api<Security>('/account/security') })
  function signOut(updated = false) {
    client.clear()
    navigate(updated ? '/login?updated=1' : '/login', { replace: true })
  }
  const change = useMutation({ mutationFn: (payload: unknown) => api('/account/password', payload), onSuccess: () => signOut(true) })
  const revoke = useMutation({ mutationFn: (id: string) =>
    api<{ current?: boolean }>(id === 'all' ? '/account/sessions/revoke-all' : '/account/sessions/' + id + '/revoke', {}),
  onSuccess: (response, id) => {
    setConfirm(undefined)
    if (id === 'all' || response.current) signOut()
    else client.invalidateQueries({ queryKey: ['account-security'] })
  } })
  return <>
    <Heading eyebrow="ACCOUNT / SECURITY" title="Account Security" description="Change your password, review account activity, and revoke sessions." action={<AccountTabs />} />
    <Panel title="Change password" subtitle="Changing your password signs out every session.">
      <form className="panel-body form-stack" onSubmit={event => {
        event.preventDefault()
        const payload = Object.fromEntries(new FormData(event.currentTarget)) as Record<string, string>
        const error = !passwordStrength(payload.password).valid ? passwordHint :
          payload.password !== payload.confirm_password ? 'Passwords do not match.' : ''
        setValidation(error)
        if (!error) change.mutate(payload)
      }}>
        <div className="form-grid"><PasswordField label="Current password" name="current_password" autocomplete="current-password" />
          <PasswordField label="New password" name="password" autocomplete="new-password" feedback /></div>
        <div className="form-grid"><PasswordField label="Confirm new password" name="confirm_password" autocomplete="new-password" /></div>
        <ErrorMessage error={validation || change.error} />
        <Button type="submit" disabled={change.isPending}><KeyRound size={16} /> {change.isPending ? 'Updating…' : 'Update password'}</Button>
      </form>
    </Panel>
    <Panel title="Active sessions" subtitle="Revoke a device you no longer recognize or use."
      action={<Button variant="outline" disabled={!security.data?.sessions.length} onClick={() => { revoke.reset(); setConfirm({ id: 'all', label: 'Sign out all sessions' }) }}>
        <LogOut size={15} /> Sign out all sessions</Button>}>
      <ErrorMessage error={security.error} />{security.isPending && <Loading />}
      {!!security.data?.sessions.length && <Table headers={['Session', 'Client', 'Started', 'Expires', 'Action']}>
        {security.data.sessions.map(item => <tr key={item.public_id}>
          <td className="wrap-cell"><strong>{item.current ? 'Current session' : 'Other session'}</strong><small>{item.agent || 'Client details unavailable'}</small></td>
          <td>{item.client ?? '—'}</td><td>{accountDate(item.created_at)}</td><td>{date(new Date(item.expires * 1000).toISOString())}</td>
          <td><Button variant="outline" onClick={() => { revoke.reset(); setConfirm({ id: item.public_id, label: item.current ? 'Sign out current session' : 'Revoke session' }) }}>Revoke</Button></td>
        </tr>)}
      </Table>}
    </Panel>
    <Panel title="Recent security activity" subtitle={security.data?.delivery === 'disabled' ?
      'Account alerts appear here. Email delivery is unavailable.' : 'Password and email changes generate alerts through the configured delivery channel.'}>
      <ErrorMessage error={security.error} />{security.isPending && <Loading />}
      {security.data && <Events events={security.data.events} />}
    </Panel>
    <Modal open={!!confirm} onOpenChange={open => { if (!open) setConfirm(undefined) }} title={confirm?.label ?? 'Revoke sessions'}
      description="Revoked sessions will need to sign in again.">
      <ErrorMessage error={revoke.error} /><div className="row-actions"><Button variant="outline" onClick={() => setConfirm(undefined)}>Cancel</Button>
        <Button variant="danger" disabled={revoke.isPending} onClick={() => { if (confirm) revoke.mutate(confirm.id) }}>{revoke.isPending ? 'Revoking…' : 'Confirm'}</Button></div>
    </Modal>
  </>
}

function Events({ events, admin = false }: { events: AuthEvent[]; admin?: boolean }) {
  return events.length ? <Table headers={admin ? ['Event', 'Account', 'Actor', 'Client', 'Time'] : ['Event', 'Client', 'Time']}>
    {events.map(item => <tr key={item.id}><td className="event-name">{eventName(item.action)}</td>
      {admin && <><td>{item.user_id ? '#' + item.user_id : '—'}</td><td>{item.actor_id ? '#' + item.actor_id : '—'}</td></>}
      <td>{item.client ?? '—'}</td><td>{date(item.at)}</td></tr>)}
  </Table> : <Empty title="No activity recorded" text="Relevant security events will appear here." />
}

type Policy = { registration_enabled: boolean; scanning_enabled: boolean; scans_per_minute: number; approved_scopes: string[]; scope_ceiling: string[] }

function PolicyEditor() {
  const client = useQueryClient()
  const policy = useQuery({ queryKey: ['admin-policy'], queryFn: () => api<Policy>('/admin/policy') })
  const save = useMutation({ mutationFn: (form: Omit<Policy, 'scope_ceiling'>) => api<Policy>('/admin/policy', form), onSuccess: data => {
    client.setQueryData(['admin-policy'], data)
    client.invalidateQueries({ queryKey: ['auth-options'] })
    client.invalidateQueries({ queryKey: ['session'] })
    client.invalidateQueries({ queryKey: ['admin-audit'] })
  } })
  const data = policy.data
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    save.mutate({ registration_enabled: form.has('registration'), scanning_enabled: form.has('scanning'),
      scans_per_minute: Number(form.get('rate')), approved_scopes: String(form.get('scopes')).split(/[\s,]+/).filter(Boolean) })
  }
  return <Panel title="Security policy" subtitle="Set registration availability, scan rate, and approved networks within the server scope ceiling.">
    <ErrorMessage error={policy.error} />{policy.isPending && <Loading />}
    {data && <form key={JSON.stringify(data)} className="panel-body form-stack" onSubmit={submit}>
      <div className="check-group"><label className="check"><input type="checkbox" name="registration" defaultChecked={data.registration_enabled} /> Allow public registration</label>
        <label className="check"><input type="checkbox" name="scanning" defaultChecked={data.scanning_enabled} /> Allow authorized scanning</label></div>
      <div className="form-grid"><label>Scans per operator per minute<input type="number" name="rate" min={1} max={10} required defaultValue={data.scans_per_minute} /></label>
        <label>Approved IPv4 CIDRs<textarea name="scopes" rows={3} defaultValue={data.approved_scopes.join('\n')} /></label></div>
      <p className="muted">Server scope ceiling <code>{data.scope_ceiling.join(', ')}</code></p>
      <ErrorMessage error={save.error} />{save.isSuccess && <Success title="Policy saved"><p>New scan requests use the updated policy.</p></Success>}
      <Button type="submit" disabled={save.isPending}>{save.isPending ? 'Saving…' : 'Save security policy'}</Button>
    </form>}
  </Panel>
}

export function AdminUsers() {
  const session = useSession()
  const client = useQueryClient()
  const [search, setSearch] = useState('')
  const [role, setRole] = useState('all')
  const [status, setStatus] = useState('all')
  const [offset, setOffset] = useState(0)
  const [auditAccount, setAuditAccount] = useState<Account>()
  const [target, setTarget] = useState<Account>()
  const isAdmin = session.data?.role === 'ADMIN'
  const users = useQuery({ queryKey: ['admin-users', search, role, status, offset], enabled: isAdmin,
    queryFn: () => api<{ users: Account[]; more: boolean; current_id: number }>('/admin/users?' +
      new URLSearchParams({ search, role, status, offset: String(offset) })) })
  const audit = useQuery({ queryKey: ['admin-audit', auditAccount?.id], enabled: isAdmin,
    queryFn: () => api<AuthEvent[]>('/admin/audit' + (auditAccount ? '?account_id=' + auditAccount.id : '')) })
  const change = useMutation({ mutationFn: (user: Account) => api('/admin/users/' + user.id + '/status',
    { status: user.account_status === 'active' ? 'suspended' : 'active' }), onSuccess: () => {
    setTarget(undefined)
    client.invalidateQueries({ queryKey: ['admin-users'] })
    client.invalidateQueries({ queryKey: ['admin-audit'] })
  } })
  if (!isAdmin) return <><Heading title="User Administration" description="Workspace identity and security controls." /><ErrorMessage error="Administrator access is required." /></>
  return <>
    <Heading eyebrow="ADMINISTRATION / ACCOUNTS" title="User Administration" description="Manage operators, review audit events, and control scanning policy." />
    <Panel title="Registered accounts" subtitle="Search the workspace account directory.">
      <div className="filter-bar"><input aria-label="Search accounts" placeholder="Name, username, or email…" value={search}
        onChange={event => { setSearch(event.target.value); setOffset(0) }} />
        <select aria-label="Filter role" value={role} onChange={event => { setRole(event.target.value); setOffset(0) }}>
          <option value="all">All roles</option><option value="USER">User</option><option value="ADMIN">Admin</option></select>
        <select aria-label="Filter account status" value={status} onChange={event => { setStatus(event.target.value); setOffset(0) }}>
          <option value="all">All statuses</option><option value="active">Active</option><option value="suspended">Suspended</option></select></div>
      <ErrorMessage error={users.error} />{users.isPending && <Loading />}
      {users.data && (users.data.users.length ? <Table headers={['Account', 'Role', 'Status', 'Registered', 'Last login', 'Actions']}>
        {users.data.users.map(item => <tr key={item.id}><td><strong>{item.username}</strong><small>{[item.full_name, item.email].filter(Boolean).join(' · ')}</small></td>
          <td><Badge value={item.role} /></td><td><Badge value={item.account_status} /></td><td>{accountDate(item.created_at)}</td><td>{accountDate(item.last_login_at)}</td>
          <td><div className="row-actions"><button className="text-link" onClick={() => setAuditAccount(item)}>Audit</button>
            <Button variant="outline" disabled={item.id === users.data.current_id} onClick={() => { change.reset(); setTarget(item) }}>
              {item.account_status === 'active' ? 'Suspend' : 'Reactivate'}</Button></div></td></tr>)}
      </Table> : <Empty title="No matching accounts" text="Adjust your search or filters." />)}
      {(offset > 0 || users.data?.more) && <div className="pagination">
        <Button variant="outline" disabled={!offset} onClick={() => setOffset(Math.max(0, offset - 50))}>Previous</Button>
        <Button variant="outline" disabled={!users.data?.more} onClick={() => setOffset(offset + 50)}>Next</Button></div>}
    </Panel>
    <Panel title="Authentication audit" subtitle={auditAccount ? 'Showing activity for ' + auditAccount.username : 'Showing recent security events across accounts'}
      action={auditAccount && <Button variant="outline" onClick={() => setAuditAccount(undefined)}>Show all accounts</Button>}>
      <ErrorMessage error={audit.error} />{audit.isPending && <Loading />}{audit.data && <Events events={audit.data} admin />}
    </Panel>
    <PolicyEditor />
    <Modal open={!!target} onOpenChange={open => { if (!open) setTarget(undefined) }}
      title={(target?.account_status === 'active' ? 'Suspend ' : 'Reactivate ') + (target?.username ?? 'account')}
      description={target?.account_status === 'active' ? 'This revokes active sessions and stops this operator’s queued or running scans.' : 'This restores account access under the current security policy.'}>
      <ErrorMessage error={change.error} /><div className="row-actions"><Button variant="outline" onClick={() => setTarget(undefined)}>Cancel</Button>
        <Button variant={target?.account_status === 'active' ? 'danger' : 'primary'} disabled={change.isPending}
          onClick={() => { if (target) change.mutate(target) }}>{change.isPending ? 'Updating…' : 'Confirm'}</Button></div>
    </Modal>
  </>
}

