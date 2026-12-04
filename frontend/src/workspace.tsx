import { lazy, Suspense, useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DropdownMenu } from 'radix-ui'
import {
  Activity, Bell, Boxes, ChevronDown, CircleAlert,
  FileText, Globe2, History, LayoutDashboard, LogOut, Menu, Network, PanelLeftClose,
  PanelLeftOpen, Radar, Search, Server, Settings, Shield, ShieldCheck, Target as TargetIcon, UserRound, Users, X,
} from 'lucide-react'
import { Link, NavLink, Navigate, Outlet, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { api, ApiError, type Asset, type Scan, type Target } from './api'
import { activeScan, scanId } from './domain'
import { safeReturn, useSession, type SessionUser } from './account-api'
import { AdminUsers, Profile, SecuritySettings } from './account-pages'
import { Brand, Button, ErrorMessage, Loading, Modal } from './ui'
import { Recon, Scans, ScanDetail, Targets } from './scan-pages'
import { Assets, DnsPage, Findings, Ports, Reports, SettingsPage } from './inventory'
const Dashboard = lazy(() => import('./dashboard'))
const Surface = lazy(() => import('./dashboard').then(module => ({ default: module.Surface })))
const Topology = lazy(() => import('./topology'))

const navigation = [
  { title: 'WORKSPACE', links: [
    { label: 'Overview', path: '/dashboard', icon: LayoutDashboard },
    { label: 'Targets', path: '/app/targets', icon: TargetIcon },
    { label: 'Reconnaissance', path: '/app/recon', icon: Radar },
    { label: 'Scan Manager', path: '/app/scans', icon: Activity },
  ] },
  { title: 'INTELLIGENCE', links: [
    { label: 'Asset Inventory', path: '/app/assets', icon: Boxes },
    { label: 'Port & Service Explorer', path: '/app/ports', icon: Server },
    { label: 'DNS Intelligence', path: '/app/dns', icon: Globe2 },
    { label: 'Attack Surface', path: '/app/surface', icon: Shield },
    { label: 'Network Topology', path: '/app/topology', icon: Network },
    { label: 'Findings', path: '/app/findings', icon: CircleAlert },
  ] },
  { title: 'OPERATIONS', links: [
    { label: 'Reports', path: '/app/reports', icon: FileText },
    { label: 'Scan History', path: '/app/history', icon: History },
    { label: 'Settings', path: '/app/settings', icon: Settings },
  ] },
]
const accountLinks = [
  { label: 'Profile', path: '/settings/profile', icon: UserRound },
  { label: 'Account Security', path: '/settings/security', icon: ShieldCheck },
]
const adminLink = { label: 'User Administration', path: '/admin/users', icon: Users }

function SearchWorkspace({ open, onOpenChange, isAdmin }: { open: boolean; onOpenChange: (open: boolean) => void; isAdmin: boolean }) {
  const [filter, setFilter] = useState('')
  const scans = useQuery({ queryKey: ['scans'], queryFn: () => api<Scan[]>('/scans'), enabled: open })
  const targets = useQuery({ queryKey: ['targets'], queryFn: () => api<Target[]>('/targets'), enabled: open })
  const assets = useQuery({ queryKey: ['assets'], queryFn: () => api<Asset[]>('/assets'), enabled: open })
  const results = [
    ...[...navigation.flatMap(section => section.links), ...accountLinks, ...(isAdmin ? [adminLink] : [])].map(item => ({ label: item.label, to: item.path, type: 'Page' })),
    ...(targets.data ?? []).map(item => ({ label: item.name + ' · ' + item.address, to: '/app/targets', type: 'Target' })),
    ...(scans.data ?? []).map(item => ({ label: scanId(item.id) + ' · ' + item.name, to: '/app/scans/' + item.id, type: 'Scan' })),
    ...(assets.data ?? []).map(item => ({ label: item.ip + ' · ' + (item.hostname || 'Asset'), to: '/app/assets?ip=' + item.ip, type: 'Asset' })),
  ].filter(item => item.label.toLowerCase().includes(filter.toLowerCase().trim())).slice(0, 12)
  return <Modal open={open} onOpenChange={onOpenChange} title="Search workspace" description="Find a page, registered target, scan, or asset.">
    <label className="visually-hidden" htmlFor="workspace-search">Search workspace</label>
    <input id="workspace-search" autoFocus placeholder="Search names, scan IDs, or IP addresses…" value={filter}
      onChange={event => setFilter(event.target.value)} />
    <ErrorMessage error={scans.error || targets.error || assets.error} />
    <div className="search-results">{results.map(item => <Link key={item.to + item.label} to={item.to}
      onClick={() => onOpenChange(false)}><span>{item.label}</span><small>{item.type}</small></Link>)}
      {!results.length && <p>No matching workspace records.</p>}</div>
  </Modal>
}

function Shell({ session }: { session: SessionUser }) {
  const { username } = session
  const isAdmin = session.role === 'ADMIN'
  const groups = [...navigation, { title: 'ACCOUNT', links: [...accountLinks, ...(isAdmin ? [adminLink] : [])] }]
  const navLinks = groups.flatMap(section => section.links)
  const client = useQueryClient()
  const navigate = useNavigate()
  const location = useLocation()
  const [collapsed, setCollapsed] = useState(false)
  const [mobile, setMobile] = useState(false)
  const [search, setSearch] = useState(false)
  const scans = useQuery({ queryKey: ['scans'], queryFn: () => api<Scan[]>('/scans'), refetchInterval: 3000 })
  const running = scans.data?.filter(scan => activeScan(scan.status)).length ?? 0
  const logout = useMutation({ mutationFn: () => api('/logout', {}), onSuccess: () => {
    client.clear()
    navigate('/login')
  } })
  useEffect(() => {
    setSearch(false)
    setMobile(false)
  }, [location.key])
  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setSearch(true)
      }
      if (event.key === 'Escape') setMobile(false)
    }
    window.addEventListener('keydown', shortcut)
    return () => window.removeEventListener('keydown', shortcut)
  }, [])
  return <div className={`shell${collapsed ? ' collapsed' : ''}${mobile ? ' mobile-open' : ''}`}>
    <a href="#main-content" className="skip">Skip to workspace content</a>
    {mobile && <button className="sidebar-shade" aria-label="Close navigation" onClick={() => setMobile(false)} />}
    <aside className="sidebar">
      <div className="sidebar-top"><Brand /><button className="icon-button mobile-close" aria-label="Close navigation" onClick={() => setMobile(false)}><X size={19} /></button></div>
      <div className="workspace-label"><span className="workspace-icon"><Shield size={16} /></span>
        <span><strong>ReconX Workspace</strong><small>Private workspace</small></span></div>
      <nav aria-label="Workspace navigation">{groups.map(section => <div className="nav-group" key={section.title}>
        <p>{section.title}</p>{section.links.map(({ label, path, icon: Icon }) => <NavLink end={path !== '/app/scans'} title={label}
          aria-label={label} to={path} key={path}><Icon size={17} /><span>{label}</span></NavLink>)}</div>)}</nav>
      <div className="sidebar-foot"><div><i /> Scope enforcement active</div>
        <button className="icon-button" aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} onClick={() => setCollapsed(!collapsed)}>
          {collapsed ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}</button></div>
    </aside>
    <div className="shell-content">
      <header className="topbar">
        <button className="icon-button mobile-toggle" aria-expanded={mobile} aria-label="Open navigation" onClick={() => setMobile(true)}><Menu size={21} /></button>
        <div className="crumb"><span>Workspace</span><span>/</span><strong>{navLinks.find(item => item.path === location.pathname)?.label ?? 'Scan details'}</strong></div>
        <div className="top-actions">
          <button className="search-trigger" aria-label="Search workspace" onClick={() => setSearch(true)}><Search size={16} /><span>Search workspace</span><kbd>Ctrl K</kbd></button>
          <Link className="scan-status" to="/app/scans"><i className={running ? 'pulse' : ''} />{scans.isError ? 'Queue unavailable' : !scans.data ? 'Checking queue' : running ? `${running} active` : 'Queue idle'}</Link>
          <DropdownMenu.Root modal={false} key={'notifications' + location.key}>
            <DropdownMenu.Trigger asChild><button className="icon-button" aria-label="Notifications"><Bell size={18} /></button></DropdownMenu.Trigger>
            <DropdownMenu.Portal><DropdownMenu.Content className="dropdown" align="end" sideOffset={8}>
              <DropdownMenu.Label>Recent scan activity</DropdownMenu.Label>
              {scans.data?.slice(0, 5).map(scan => <DropdownMenu.Item asChild key={scan.id}>
                <Link to={'/app/scans/' + scan.id}>{scan.name}<small>{scan.status}</small></Link></DropdownMenu.Item>)}
              {!scans.data?.length && <div className="dropdown-note">{scans.isError ? 'Scan activity unavailable.' : 'No scan activity yet.'}</div>}
            </DropdownMenu.Content></DropdownMenu.Portal>
          </DropdownMenu.Root>
          <DropdownMenu.Root modal={false} key={'user' + location.key}>
            <DropdownMenu.Trigger asChild><button className="profile-trigger" aria-label="User profile"><span>{username.slice(0, 2).toUpperCase()}</span><ChevronDown size={13} /></button></DropdownMenu.Trigger>
            <DropdownMenu.Portal><DropdownMenu.Content className="dropdown" align="end" sideOffset={8}>
              <DropdownMenu.Label>Signed in as {username} · {session.role}</DropdownMenu.Label>
              <DropdownMenu.Item asChild><Link to="/settings/profile"><UserRound size={15} /> Profile</Link></DropdownMenu.Item>
              <DropdownMenu.Item asChild><Link to="/settings/security"><ShieldCheck size={15} /> Account security</Link></DropdownMenu.Item>
              <DropdownMenu.Item asChild><Link to="/app/settings"><Settings size={15} /> Workspace settings</Link></DropdownMenu.Item>
              <DropdownMenu.Item disabled={logout.isPending} onSelect={() => logout.mutate()}><LogOut size={15} /> Sign out</DropdownMenu.Item>
            </DropdownMenu.Content></DropdownMenu.Portal>
          </DropdownMenu.Root>
        </div>
      </header>
      <main id="main-content" className="workspace-main" tabIndex={-1}>
        <ErrorMessage error={logout.error} />
        {session.verification_required && !session.email_verified && <div className="notice verification-banner">
          <ShieldCheck size={19} /><div><strong>Email verification required for scanning</strong>
          <p>Confirm your email or resend the verification link from your <Link className="text-link" to="/settings/profile">profile</Link>.</p></div>
        </div>}
        <Suspense fallback={<Loading />}><Outlet /></Suspense>
      </main>
      <footer className="workspace-footer"><span>Created by <a href="https://www.linkedin.com/in/bakarcipher/">BakarCipher</a></span><span><ShieldCheck size={13} /> Authorized assessments only</span></footer>
    </div>
    <SearchWorkspace key={String(search)} open={search} onOpenChange={setSearch} isAdmin={isAdmin} />
  </div>
}

export default function Workspace() {
  const session = useSession()
  const location = useLocation()
  if (session.isPending) return <Loading />
  if (session.error instanceof ApiError && session.error.status === 401) {
    const destination = safeReturn(location.pathname + location.search)
    return <Navigate to={'/login?returnTo=' + encodeURIComponent(destination)} replace />
  }
  if (!session.data) return <main className="wrap"><ErrorMessage error={session.error} />
    <Button onClick={() => session.refetch()}>Retry connection</Button></main>
  return <Routes><Route element={<Shell session={session.data} />}>
    <Route path="/dashboard" element={<Dashboard />} />
    <Route path="/app" element={<Navigate to="/dashboard" replace />} />
    <Route path="/app/targets" element={<Targets />} /><Route path="/app/recon" element={<Recon />} />
    <Route path="/app/scans" element={<Scans />} /><Route path="/app/scans/:id" element={<ScanDetail />} />
    <Route path="/app/history" element={<Scans history />} />
    <Route path="/app/assets" element={<Assets />} /><Route path="/app/ports" element={<Ports />} />
    <Route path="/app/dns" element={<DnsPage />} /><Route path="/app/surface" element={<Surface />} />
    <Route path="/app/topology" element={<Topology />} /><Route path="/app/findings" element={<Findings />} />
    <Route path="/app/reports" element={<Reports />} /><Route path="/app/settings" element={<SettingsPage />} />
    <Route path="/settings/profile" element={<Profile />} /><Route path="/settings/security" element={<SecuritySettings />} />
    <Route path="/admin/users" element={<AdminUsers />} />
    <Route path="*" element={<Navigate to="/dashboard" replace />} />
  </Route></Routes>
}
