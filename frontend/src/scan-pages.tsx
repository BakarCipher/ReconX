import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, ArrowLeft, ArrowRight, ClipboardCheck, Clock3, Globe2, Plus, Radar, ShieldCheck, Square, Terminal } from 'lucide-react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { motion } from 'motion/react'
import { api, type Change, type Profile, type Scan, type ScanDetails, type Target } from './api'
import { useSession } from './account-api'
import { activeScan, date, profiles, scanId, scanSchema, targetSchema } from './domain'
import { Badge, Button, Empty, ErrorMessage, Heading, Loading, Modal, Panel, Table } from './ui'

export function NewScanButton() {
  return <Button asChild><Link to="/app/recon"><Plus size={17} /> New scan</Link></Button>
}

function NoScans() {
  return <Empty title="No scans yet" text="Run a scan against an authorized target to collect observations." to="/app/recon" cta="Configure a scan" />
}

export function Targets() {
  const [open, setOpen] = useState(false)
  const [validation, setValidation] = useState('')
  const client = useQueryClient()
  const list = useQuery({ queryKey: ['targets'], queryFn: () => api<Target[]>('/targets') })
  const save = useMutation({ mutationFn: (values: unknown) => api<Target>('/targets', values), onSuccess: () => {
    client.invalidateQueries({ queryKey: ['targets'] })
    client.invalidateQueries({ queryKey: ['dashboard'] })
    setOpen(false)
  } })
  return <>
    <Heading eyebrow="WORKSPACE / SCOPE" title="Targets" description="Register the systems you’re authorized to assess and review their pinned IPv4 restrictions."
      action={<Button onClick={() => { save.reset(); setValidation(''); setOpen(true) }}><Plus size={17} /> Register target</Button>} />
    <Panel title="Authorized targets" subtitle={list.data ? `${list.data.length} registered targets` : 'Workspace scope registry'}>
      <ErrorMessage error={list.error} />{list.isPending && <Loading />}
      {list.data?.length === 0 && <Empty title="No authorized targets" text="Start by registering an IPv4 address, private CIDR, or approved hostname." />}
      {!!list.data?.length && <Table headers={['Target', 'Destination', 'Environment', 'Approved scope', 'Added', 'Actions']}>
        {list.data.map(target => <tr key={target.id}>
          <td><strong>{target.name}</strong>{target.description && <small>{target.description}</small>}</td>
          <td><code>{target.address}</code></td><td><Badge value={target.environment} /></td>
          <td><code>{target.restrictions.join(', ')}</code><small>{target.authorization}</small></td>
          <td>{date(target.created_at)}</td><td><div className="row-actions"><Link className="text-link" to={`/app/recon?target=${target.id}`}>Scan <ArrowRight size={13} /></Link>
            <Link className="text-link" to={`/app/history?target=${target.id}`}>History</Link></div></td>
        </tr>)}
      </Table>}
    </Panel>
    <Modal open={open} onOpenChange={setOpen} title="Register authorized target" description="The server checks the destination against the configured approved scope.">
      <form className="form-stack" onSubmit={event => {
        event.preventDefault()
        const data = new FormData(event.currentTarget)
        const parsed = targetSchema.safeParse({ ...Object.fromEntries(data), approved: data.has('approved') })
        if (!parsed.success) return setValidation(parsed.error.issues[0].message)
        setValidation('')
        save.mutate(parsed.data)
      }}>
        <div className="form-grid"><label>Target name<input name="name" required maxLength={100} placeholder="Local lab" /></label>
          <label>Environment<select name="environment"><option>Lab</option><option>Development</option><option>Staging</option><option>Production</option></select></label></div>
        <label>IPv4, private CIDR, or hostname<input name="address" required maxLength={253} placeholder="127.0.0.1" /></label>
        <label>Description <small>Optional</small><textarea name="description" maxLength={1000} rows={2} /></label>
        <label>Authorization reference<textarea name="authorization" minLength={8} maxLength={500} required rows={2} placeholder="Who approved this assessment and what scope was approved?" /></label>
        <label className="check"><input type="checkbox" name="approved" required /> I have explicit permission to assess this destination.</label>
        <ErrorMessage error={validation || save.error} />
        <Button disabled={save.isPending} type="submit"><ShieldCheck size={17} /> {save.isPending ? 'Validating scope…' : 'Register target'}</Button>
      </form>
    </Modal>
  </>
}

export function Recon() {
  const session = useSession()
  const [params] = useSearchParams()
  const [targetId, setTargetId] = useState(Number(params.get('target')) || 0)
  const [profile, setProfile] = useState<Profile>('standard')
  const [validation, setValidation] = useState('')
  const navigate = useNavigate()
  const client = useQueryClient()
  const targets = useQuery({ queryKey: ['targets'], queryFn: () => api<Target[]>('/targets') })
  const target = targets.data?.find(item => item.id === targetId)
  const queued = useMutation({ mutationFn: (values: unknown) => api<Scan>('/scans', values), onSuccess: scan => {
    client.invalidateQueries({ queryKey: ['scans'] })
    client.invalidateQueries({ queryKey: ['dashboard'] })
    navigate('/app/scans/' + scan.id)
  } })
  const tcp = profile === 'standard' || profile === 'deep'
  return <>
    <Heading eyebrow="WORKSPACE / SCAN CONFIGURATION" title="Reconnaissance" description="Choose a scope and a scan profile. Review the planned activity before starting." />
    <ErrorMessage error={targets.error} />{targets.isPending && <Loading />}
    {targets.data?.length === 0 && <Panel title="Register an authorized target"><Empty title="An authorized target is required"
      text="Your workspace needs a registered target before the scan worker can run." to="/app/targets" cta="Manage targets" /></Panel>}
    {!!targets.data?.length && <div className="configuration">
      <Panel title="Configure scan" subtitle="Select the behavior and destination for this run.">
        <form className="form-stack panel-body" onSubmit={event => {
          event.preventDefault()
          const values = new FormData(event.currentTarget)
          const parsed = scanSchema.safeParse({ name: values.get('name'), target_id: targetId, profile,
            ports: tcp ? String(values.get('ports')).trim() : '', identify: tcp && values.has('identify'),
            dns: values.has('dns'), approved: values.has('approved') })
          if (!parsed.success) return setValidation(parsed.error.issues[0].message)
          setValidation('')
          queued.mutate(parsed.data)
        }}>
          <div className="form-grid"><label>Scan name<input name="name" required maxLength={100} placeholder="Local lab baseline" /></label>
            <label>Authorized target<select value={targetId || ''} required onChange={event => setTargetId(Number(event.target.value))}>
              <option value="">Choose a target</option>{targets.data.map(item => <option value={item.id} key={item.id}>{item.name} · {item.address}</option>)}
            </select></label></div>
          <fieldset><legend>Scan profile</legend><div className="profile-grid">
            {Object.entries(profiles).map(([key, value]) => <label className={'radio-card' + (profile === key ? ' chosen' : '')} key={key}>
              <input type="radio" name="profile" checked={profile === key} onChange={() => setProfile(key as Profile)} />
              <span><strong>{value.name}</strong><small>{value.desc}</small></span></label>)}
          </div></fieldset>
          {tcp && <label>TCP ports <small>Optional override</small><input name="ports" maxLength={1600} placeholder="22,80,443,8000-8010" />
            <small>Leave empty for the profile defaults. Up to 256 unique ports.</small></label>}
          <div className="check-group">
            {tcp && <label className="check"><input type="checkbox" name="identify" key={profile} defaultChecked={profile === 'deep'} disabled={profile === 'deep'} />
              Probe open TCP listeners for service and version details</label>}
            {profile !== 'dns' && <label className="check"><input type="checkbox" name="dns" /> Include DNS and reverse DNS analysis</label>}
            <label className="check"><input type="checkbox" name="approved" required /> I confirm this assessment is authorized.</label>
          </div>
          <ErrorMessage error={validation || queued.error} />
          <Button type="submit" disabled={queued.isPending || session.data?.can_scan !== true}><Radar size={17} /> {queued.isPending ? 'Queuing scan…' : 'Queue scan'}</Button>
        </form>
      </Panel>
      <Panel title="Scope preview" subtitle="Execution policy"><div className="panel-body stack">
        <div className="notice"><ShieldCheck size={20} /><div><strong>Scope verification enabled</strong><p>The worker checks the scope again immediately before execution.</p></div></div>
        <dl className="facts"><div><dt>Destination</dt><dd><code>{target?.address ?? 'Select a target'}</code></dd></div>
          <div><dt>Pinned restrictions</dt><dd><code>{target?.restrictions.join(', ') ?? '—'}</code></dd></div>
          <div><dt>Profile</dt><dd>{profiles[profile].name}</dd></div>
          <div><dt>Activity</dt><dd>{profiles[profile].desc}</dd></div></dl>
        <p className="muted">Firewalls can hide hosts by suppressing discovery responses.</p>
      </div></Panel>
    </div>}
  </>
}

export function ScanRows({ scans }: { scans: Scan[] }) {
  return <Table headers={['Scan', 'Target', 'Profile', 'Status', 'Created', 'Details']}>
    {scans.map(scan => <tr key={scan.id}><td><strong>{scan.name}</strong><small><code>{scanId(scan.id)}</code></small></td>
      <td><code>{scan.target}</code></td><td>{profiles[scan.profile].name}</td><td><Badge value={scan.status} /></td>
      <td>{date(scan.created_at)}</td><td><Link className="text-link" to={'/app/scans/' + scan.id}>Open <ArrowRight size={14} /></Link></td></tr>)}
  </Table>
}

export function Scans({ history = false }: { history?: boolean }) {
  const [params] = useSearchParams()
  const [state, setState] = useState('all')
  const scans = useQuery({ queryKey: ['scans'], queryFn: () => api<Scan[]>('/scans'), refetchInterval: 2500 })
  const items = scans.data?.filter(scan => (!history || !activeScan(scan.status)) &&
    (state === 'all' || scan.status === state) && (!params.get('target') || scan.target_id === Number(params.get('target'))))
  return <>
    <Heading eyebrow="OPERATIONS / SCANS" title={history ? 'Scan History' : 'Scan Manager'}
      description={history ? 'Review finished, cancelled, and failed assessments.' : 'Monitor the worker queue, open scan details, and review assessment results.'}
      action={<NewScanButton />} />
    <Panel title={history ? 'Past assessments' : 'Assessment queue'} subtitle={items ? `${items.length} matching scans` : 'Scan activity'}
      action={<select aria-label="Filter scan state" value={state} onChange={event => setState(event.target.value)}>
        <option value="all">All statuses</option>{(history ? ['completed', 'failed', 'cancelled'] : ['queued', 'running', 'completed', 'failed', 'cancelled']).map(status =>
          <option key={status} value={status}>{status}</option>)}</select>}>
      <ErrorMessage error={scans.error} />{scans.isPending && <Loading />}
      {items?.length ? <ScanRows scans={items} /> : scans.data?.length === 0 ? <NoScans /> :
        items && <Empty title="No matching scans" text="Try another status or wait for your current scan to finish." />}
    </Panel>
  </>
}

function Elapsed({ scan }: { scan: Scan }) {
  const [now, setNow] = useState(Date.now())
  useEffect(() => {
    if (scan.status !== 'running') return
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [scan.status])
  if (!scan.started_at) return '—'
  const seconds = Math.max(0, Math.floor(((scan.finished_at ? Date.parse(scan.finished_at) : now) - Date.parse(scan.started_at)) / 1000))
  return <code>{Math.floor(seconds / 60)}m {seconds % 60}s</code>
}

export function ChangesTable({ changes }: { changes: Change[] }) {
  return changes.length ? <Table headers={['Change', 'Asset', 'Evidence']}>
    {changes.map((change, index) => <tr key={index}><td>{change.kind}</td><td><code>{change.ip}</code></td><td>{change.detail}</td></tr>)}
  </Table> : <Empty title="No changes observed" text="Comparable observations show no asset or listener changes." />
}

export function ScanDetail() {
  const { id } = useParams()
  const client = useQueryClient()
  const [baseline, setBaseline] = useState(0)
  const [confirm, setConfirm] = useState(false)
  const query = useQuery({ queryKey: ['scan', id], queryFn: () => api<ScanDetails>('/scans/' + id),
    refetchInterval: state => state.state.data && activeScan(state.state.data.status) ? 1200 : false })
  const scan = query.data
  const scans = useQuery({ queryKey: ['scans'], queryFn: () => api<Scan[]>('/scans') })
  const compare = useQuery({ queryKey: ['compare', id, baseline], queryFn: () => api<Change[]>(`/scans/${id}/compare/${baseline}`), enabled: !!baseline })
  const cancel = useMutation({ mutationFn: () => api(`/scans/${id}/cancel`, {}), onSuccess: () => {
    setConfirm(false)
    client.invalidateQueries({ queryKey: ['scan', id] })
    client.invalidateQueries({ queryKey: ['scans'] })
  } })
  useEffect(() => {
    if (scan?.status === 'completed') {
      client.invalidateQueries({ queryKey: ['assets'] })
      client.invalidateQueries({ queryKey: ['dns'] })
      client.invalidateQueries({ queryKey: ['dashboard'] })
    }
  }, [scan?.status, client])
  if (!scan) return query.isPending ? <Loading /> : <ErrorMessage error={query.error} />
  const running = activeScan(scan.status)
  const discoveryEvent = scan.events.findLast(item => item.message.startsWith('Discovery observed '))
  const portEvent = scan.events.findLast(item => item.message.startsWith('TCP scan observed '))
  const baselines = scans.data?.filter(item => item.id < scan.id && item.status === 'completed' &&
    item.profile !== 'dns' && item.target_id === scan.target_id && JSON.stringify(item.scope) === JSON.stringify(scan.scope))
  return <>
    <Link className="text-link back-link" to="/app/scans"><ArrowLeft size={15} /> Scan Manager</Link>
    <Heading eyebrow={scanId(scan.id) + ' / SCAN DETAILS'} title={scan.name}
      description={profiles[scan.profile].name + ' · ' + scan.target}
      action={running ? <Button variant="danger" onClick={() => setConfirm(true)}><Square size={15} /> Cancel scan</Button> : <Badge value={scan.status} />} />
    <ErrorMessage error={query.error || scan.error} />
    <div className="detail-summary">
      <div><Activity size={17} /><span>State</span><Badge value={scan.status} /></div>
      <div><Clock3 size={17} /><span>Elapsed</span><Elapsed scan={scan} /></div>
      <div><Radar size={17} /><span>Hosts discovered</span><strong>{running ? discoveryEvent?.message.match(/\d+/)?.[0] ?? '—' : scan.hosts.length}</strong></div>
      <div><Globe2 size={17} /><span>Open ports</span><strong>{running ? portEvent?.message.match(/\d+/)?.[0] ?? '—' : scan.hosts.flatMap(host => host.ports).filter(port => port.state === 'open').length}</strong></div>
    </div>
    <Panel title="Scan events" subtitle={scan.scope ? 'Pinned scope · ' + scan.scope.join(', ') : 'Worker timeline'}>
      {running && <div className="progress-track" role="progressbar" aria-label="Scan in progress">
        <motion.div initial={{ x: '-100%' }} animate={{ x: '400%' }} transition={{ repeat: Infinity, duration: 2, ease: 'linear' }} /></div>}
      <ol className="event-list">{scan.events.map(event => <li key={event.id}><Terminal size={15} /><time dateTime={event.at}>{date(event.at)}</time><span>{event.message}</span></li>)}</ol>
    </Panel>
    {scan.status === 'completed' && <>
      <Panel title="Observed hosts" subtitle="A firewall can suppress discovery responses.">
        {scan.hosts.length ? <Table headers={['IPv4 address', 'Hostname', 'Status', 'Discovery reason', 'MAC / vendor', 'Open TCP']}>
          {scan.hosts.map(host => <tr key={host.id}><td><Link className="text-link mono" to={'/app/assets?ip=' + host.ip}>{host.ip}</Link></td>
            <td>{host.hostname || '—'}</td><td><Badge value={host.status} /></td><td>{host.reason ?? '—'}</td>
            <td>{[host.mac, host.vendor].filter(Boolean).join(' · ') || '—'}</td><td>{host.ports.filter(port => port.state === 'open').length}</td></tr>)}
        </Table> : <Empty title="No hosts observed" text="The selected scan returned no responding IPv4 hosts." />}
      </Panel>
      {!!scan.dns_records.length && <Panel title="DNS observations"><Table headers={['Query', 'Type', 'Answer', 'TTL']}>
        {scan.dns_records.map(record => <tr key={record.id}><td><code>{record.query}</code></td><td>{record.kind}</td><td><code>{record.value}</code></td><td>{record.ttl}s</td></tr>)}
      </Table></Panel>}
      {scan.profile !== 'dns' && <Panel title="Compare observations" subtitle="Choose an earlier assessment with the same pinned scope."
        action={<select aria-label="Comparison baseline" value={baseline} onChange={event => setBaseline(Number(event.target.value))}>
          <option value={0}>Choose baseline</option>{baselines?.map(item => <option key={item.id} value={item.id}>{scanId(item.id)} · {item.name}</option>)}</select>}>
        <ErrorMessage error={compare.error || scans.error} />
        {baseline ? compare.isPending ? <Loading /> : compare.data && <ChangesTable changes={compare.data} />
          : <Empty title="Choose a comparison baseline" text="Changes are based on shared observed TCP coverage." />}
      </Panel>}
      <Button variant="outline" asChild><Link to={`/app/reports?scan=${scan.id}`}><ClipboardCheck size={16} /> Create a report</Link></Button>
    </>}
    <Modal open={confirm} onOpenChange={setConfirm} title="Cancel this scan?" description="The worker will stop this run and record the cancellation in scan history.">
      <ErrorMessage error={cancel.error} /><div className="row-actions"><Button variant="outline" onClick={() => setConfirm(false)}>Keep scan</Button>
        <Button variant="danger" disabled={cancel.isPending} onClick={() => cancel.mutate()}>Cancel scan</Button></div>
    </Modal>
  </>
}
