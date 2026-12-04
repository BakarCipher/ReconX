import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowDownToLine, ArrowLeft, ArrowRight, FileText, Search, ShieldCheck } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, type Asset, type Dns, type Port, type Report, type Scan } from './api'
import { csv, date, download, profiles, scanId, severities, subnet } from './domain'
import { Badge, Button, Empty, ErrorMessage, Heading, Loading, Modal, Panel, Table } from './ui'

export const useAssets = () => useQuery({ queryKey: ['assets'], queryFn: () => api<Asset[]>('/assets') })
export const openPorts = (asset: Asset) => asset.ports.filter(port => port.state === 'open')

export function AssetDrawer({ asset, close, showSubnet }: { asset?: Asset; close: () => void; showSubnet?: () => void }) {
  return <Modal drawer open={!!asset} onOpenChange={open => { if (!open) close() }} title={asset?.ip ?? 'Asset detail'}
    description={asset?.hostname ?? 'Observed IPv4 asset'}>
    {asset && <div className="stack">
      <div className="notice"><ShieldCheck size={19} /><div><strong>Last observed asset</strong><p>Recorded by {scanId(asset.scan_id)}.</p></div></div>
      {showSubnet && <Button variant="outline" onClick={showSubnet}>Show assets in {subnet(asset.ip)}</Button>}
      <dl className="facts"><div><dt>Risk</dt><dd><Badge value={asset.risk} /></dd></div>
        <div><dt>Device estimate</dt><dd>{asset.device_type ?? 'Unclassified'}</dd></div>
        <div><dt>OS estimate</dt><dd>{asset.os_type ?? 'Unavailable'}</dd></div>
        <div><dt>MAC address</dt><dd><code>{asset.mac ?? 'Unavailable'}</code></dd></div>
        <div><dt>Vendor</dt><dd>{asset.vendor ?? 'Unavailable'}</dd></div>
        <div><dt>Discovery response</dt><dd>{asset.reason ?? 'Unavailable'}</dd></div>
        <div><dt>First seen</dt><dd>{date(asset.first_seen)}</dd></div><div><dt>Last seen</dt><dd>{date(asset.last_seen)}</dd></div></dl>
      <h3>TCP observations</h3>
      {asset.port_scan_id && <p className="muted">Source: {scanId(asset.port_scan_id)}</p>}
      {asset.ports.length ? <Table headers={['Port', 'State', 'Service', 'Evidence']}>
        {asset.ports.map(port => <tr key={port.id}><td><code>{port.number}/{port.protocol}</code></td><td><Badge value={port.state} /></td>
          <td>{port.service?.name ?? '—'}</td><td>{detection(port)}</td></tr>)}
      </Table> : <p className="muted">No detailed TCP observations recorded.</p>}
      <h3>Observation history</h3><div className="history-list">
        {asset.history.map(item => <Link key={item.id} to={'/app/scans/' + item.id} onClick={close}>
          <span><strong>{item.name}</strong><small>{profiles[item.profile].name} · {date(item.at)}</small></span><ArrowRight size={15} /></Link>)}
      </div>
      {asset.history.length > 1 && <p className="muted">Open a completed scan to compare it against an earlier baseline for the same scope.</p>}
    </div>}
  </Modal>
}

function SearchFilter({ value, change, placeholder }: { value: string; change: (value: string) => void; placeholder: string }) {
  return <label className="field-search"><Search size={15} /><input value={value} onChange={event => change(event.target.value)}
    aria-label={placeholder} placeholder={placeholder} /></label>
}
function Pagination({ page, pages, setPage }: { page: number; pages: number; setPage: (page: number) => void }) {
  return pages > 1 ? <div className="pagination"><span>Page {page + 1} of {pages}</span>
    <Button variant="outline" disabled={page === 0} onClick={() => setPage(page - 1)}><ArrowLeft size={15} /> Previous</Button>
    <Button variant="outline" disabled={page === pages - 1} onClick={() => setPage(page + 1)}>Next <ArrowRight size={15} /></Button></div> : null
}

export function Assets() {
  const [params, setParams] = useSearchParams()
  const [search, setSearch] = useState('')
  const [risk, setRisk] = useState('all')
  const [sort, setSort] = useState('recent')
  const [page, setPage] = useState(0)
  const query = useAssets()
  const assets = (query.data ?? []).filter(asset => (risk === 'all' || asset.risk === risk) &&
    [asset.ip, asset.hostname, asset.vendor].some(item => item?.toLowerCase().includes(search.trim().toLowerCase())))
  if (sort === 'ip') assets.sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }))
  if (sort === 'risk') assets.sort((a, b) => severities.indexOf(b.risk) - severities.indexOf(a.risk))
  const pages = Math.ceil(assets.length / 20)
  const current = Math.min(page, Math.max(0, pages - 1))
  return <>
    <Heading eyebrow="INTELLIGENCE / INVENTORY" title="Asset Inventory" description="Browse observed IPv4 assets, their latest port observations, and assessment history."
      action={<Button variant="outline" disabled={!assets.length} onClick={() => download('reconx-assets.csv', csv([
        ['IPv4', 'Hostname', 'Subnet', 'Risk', 'Open ports', 'First seen', 'Last seen'],
        ...assets.map(asset => [asset.ip, asset.hostname, subnet(asset.ip), asset.risk, openPorts(asset).map(port => port.number).join(' '), asset.first_seen, asset.last_seen]),
      ]), 'text/csv')}><ArrowDownToLine size={16} /> Export CSV</Button>} />
    <Panel title="Observed assets" subtitle={`${assets.length} matching assets`}>
      <div className="filter-bar"><SearchFilter value={search} change={value => { setSearch(value); setPage(0) }} placeholder="Search assets…" />
        <select aria-label="Filter by severity" value={risk} onChange={event => { setRisk(event.target.value); setPage(0) }}>
          <option value="all">All severities</option>{severities.map(item => <option key={item}>{item}</option>)}</select>
        <select aria-label="Sort assets" value={sort} onChange={event => { setSort(event.target.value); setPage(0) }}>
          <option value="recent">Latest observed</option><option value="ip">IPv4 address</option><option value="risk">Highest severity</option></select></div>
      <ErrorMessage error={query.error} />{query.isPending && <Loading />}
      {assets.length ? <><Table headers={['Asset', 'Logical subnet', 'Open ports', 'Services', 'Risk', 'Last seen']}>
        {assets.slice(current * 20, (current + 1) * 20).map(asset => <tr key={asset.ip}>
          <td><button className="text-link mono" onClick={() => setParams({ ip: asset.ip })}>{asset.ip}</button><small>{asset.hostname ?? asset.device_type ?? asset.vendor ?? 'Unclassified device'}</small></td>
          <td><code>{subnet(asset.ip)}</code></td><td>{openPorts(asset).length}</td><td>{[...new Set(openPorts(asset).map(port => port.service?.name).filter(Boolean))].slice(0, 4).join(', ') || '—'}</td>
          <td><Badge value={asset.risk} /></td><td>{date(asset.last_seen)}</td>
        </tr>)}
      </Table><Pagination page={current} pages={pages} setPage={setPage} /></> :
        query.data && <Empty title={query.data.length ? 'No matching assets' : 'No assets observed yet'}
          text="Run authorized discovery or adjust the inventory filters." to="/app/recon" cta="Configure a scan" />}
    </Panel>
    <AssetDrawer asset={query.data?.find(item => item.ip === params.get('ip'))} close={() => setParams({})} />
  </>
}

function detection(port: Port) {
  if (!port.service?.name) return 'Unidentified'
  if (port.service.method === 'probed') return 'Nmap probe' + (port.service.confidence == null ? '' : ` · confidence ${port.service.confidence}/10`)
  return 'Port-based estimate'
}

export function Ports() {
  const query = useAssets()
  const [search, setSearch] = useState('')
  const [state, setState] = useState('open')
  const [page, setPage] = useState(0)
  const rows = useMemo(() => (query.data ?? []).flatMap(asset => asset.ports
    .filter(port => (state === 'all' || port.state === state) &&
      `${asset.ip} ${port.number} ${port.service?.name ?? ''} ${port.service?.product ?? ''}`.toLowerCase().includes(search.toLowerCase().trim()))
    .map(port => ({ asset, port }))), [query.data, search, state])
  const pages = Math.ceil(rows.length / 25)
  const current = Math.min(page, Math.max(0, pages - 1))
  return <>
    <Heading eyebrow="INTELLIGENCE / SERVICES" title="Port & Service Explorer" description="Review observed TCP states, identified products, and the evidence behind service names." />
    <Panel title="TCP observations" subtitle={`${rows.length} matching records · latest port scan per asset`}>
      <div className="filter-bar"><SearchFilter value={search} change={value => { setSearch(value); setPage(0) }} placeholder="Search ports, services, or IPs…" />
        <select value={state} aria-label="Filter port state" onChange={event => { setState(event.target.value); setPage(0) }}>
          <option value="open">Open listeners</option><option value="all">All detailed states</option><option value="closed">Closed</option><option value="filtered">Filtered</option></select></div>
      <ErrorMessage error={query.error} />{query.isPending && <Loading />}
      {rows.length ? <><Table headers={['Asset', 'Port', 'State', 'Service', 'Product / version', 'Identification']}>
        {rows.slice(current * 25, (current + 1) * 25).map(({ asset, port }) => <tr key={port.id}>
          <td><Link className="text-link mono" to={'/app/assets?ip=' + asset.ip}>{asset.ip}</Link></td><td><code>{port.number}/{port.protocol}</code></td>
          <td><Badge value={port.state} /><small>{port.reason}</small></td><td>{port.service?.name ?? '—'}</td>
          <td>{[port.service?.product, port.service?.version].filter(Boolean).join(' ') || '—'}</td><td>{detection(port)}</td></tr>)}
      </Table><Pagination page={current} pages={pages} setPage={setPage} /></> :
        query.data && <Empty title="No matching TCP observations" text="Run a TCP-enabled scan or adjust the filters." to="/app/recon" cta="Configure a scan" />}
    </Panel>
  </>
}

export function DnsPage() {
  const query = useQuery({ queryKey: ['dns'], queryFn: () => api<Dns[]>('/dns') })
  const [search, setSearch] = useState('')
  const [kind, setKind] = useState('all')
  const [page, setPage] = useState(0)
  const rows = (query.data ?? []).filter(record => (kind === 'all' || record.kind === kind) &&
    (record.query + ' ' + record.value).toLowerCase().includes(search.toLowerCase().trim()))
  const pages = Math.ceil(rows.length / 25)
  const current = Math.min(page, Math.max(0, pages - 1))
  return <>
    <Heading eyebrow="INTELLIGENCE / RESOLUTION" title="DNS Intelligence" description="Review forward and reverse DNS records collected within your assessments." />
    <Panel title="DNS records" subtitle={`${rows.length} matching records`}>
      <div className="filter-bar"><SearchFilter value={search} change={value => { setSearch(value); setPage(0) }} placeholder="Search DNS records…" />
        <select value={kind} aria-label="DNS record type" onChange={event => { setKind(event.target.value); setPage(0) }}>
          <option value="all">All record types</option>{['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'PTR'].map(item => <option key={item}>{item}</option>)}</select></div>
      <ErrorMessage error={query.error} />{query.isPending && <Loading />}
      {rows.length ? <><Table headers={['Query', 'Type', 'Answer', 'TTL', 'Scan']}>
        {rows.slice(current * 25, (current + 1) * 25).map(record => <tr key={record.id}><td><code>{record.query}</code></td>
          <td><Badge value={record.kind} /></td><td className="wrap-cell"><code>{record.value}</code></td><td>{record.ttl}s</td>
          <td><Link className="text-link" to={'/app/scans/' + record.scan_id}>{record.scan_name}</Link></td></tr>)}
      </Table><Pagination page={current} pages={pages} setPage={setPage} /></> :
        query.data && <Empty title="No matching DNS records" text="Run the DNS Intelligence profile or enable DNS on a network scan." to="/app/recon" cta="Configure a scan" />}
    </Panel>
  </>
}

export function Findings() {
  const query = useAssets()
  const [severity, setSeverity] = useState('all')
  const [page, setPage] = useState(0)
  const rows = (query.data ?? []).flatMap(asset => asset.findings.filter(item => severity === 'all' || item.severity === severity)
    .map(item => ({ asset, item }))).sort((a, b) => severities.indexOf(b.item.severity) - severities.indexOf(a.item.severity))
  const pages = Math.ceil(rows.length / 15)
  const current = Math.min(page, Math.max(0, pages - 1))
  return <>
    <Heading eyebrow="INTELLIGENCE / EVIDENCE" title="Findings" description="Triage observed exposure and potential concerns with evidence, severity, and recommended actions." />
    <Panel title="Evidence register" subtitle={`${rows.length} matching observations`}
      action={<select aria-label="Finding severity" value={severity} onChange={event => { setSeverity(event.target.value); setPage(0) }}>
        <option value="all">All severities</option>{severities.map(item => <option key={item}>{item}</option>)}</select>}>
      <ErrorMessage error={query.error} />{query.isPending && <Loading />}
      {rows.length ? <><div className="finding-list">
        {rows.slice(current * 15, (current + 1) * 15).map(({ asset, item }) => <article key={item.id}>
          <div><Badge value={item.severity} /><span className="muted">{item.category.replaceAll('_', ' ')}</span></div>
          <h3>{item.title}</h3><Link className="text-link mono" to={'/app/assets?ip=' + asset.ip}>{asset.ip}</Link>
          <code className="evidence">{item.evidence}</code><p>{item.explanation}</p><p><strong>Recommended action</strong> {item.mitigation}</p>
          <small>{date(item.detected_at)}</small></article>)}</div><Pagination page={current} pages={pages} setPage={setPage} /></> :
        query.data && <Empty title="No matching findings" text="Findings appear when a completed scan observes TCP exposure." to="/app/recon" cta="Configure a scan" />}
    </Panel>
  </>
}

const reportKinds = {
  executive: 'Executive Summary', discovery: 'Network Discovery Report', inventory: 'Port & Service Inventory',
  surface: 'Attack Surface Assessment', technical: 'Detailed Technical Findings', comparison: 'Scan Comparison Report',
}

export function Reports() {
  const client = useQueryClient()
  const [params] = useSearchParams()
  const [scanIdValue, setScanId] = useState(Number(params.get('scan')) || 0)
  const [baseline, setBaseline] = useState(0)
  const [kind, setKind] = useState('executive')
  const scans = useQuery({ queryKey: ['scans'], queryFn: () => api<Scan[]>('/scans') })
  const reports = useQuery({ queryKey: ['reports'], queryFn: () => api<Report[]>('/reports') })
  const create = useMutation({ mutationFn: () => api<Report>('/reports', {
    scan_id: scanIdValue, kind, baseline_id: kind === 'comparison' ? baseline : null,
  }), onSuccess: () => client.invalidateQueries({ queryKey: ['reports'] }) })
  const completed = scans.data?.filter(scan => scan.status === 'completed') ?? []
  const selected = completed.find(scan => scan.id === scanIdValue)
  const candidates = completed.filter(scan => selected && scan.id < selected.id && scan.target_id === selected.target_id &&
    selected.profile !== 'dns' && scan.profile !== 'dns' && JSON.stringify(scan.scope) === JSON.stringify(selected.scope))
  return <>
    <Heading eyebrow="OPERATIONS / REPORTING" title="Reports" description="Generate downloadable, branded PDF assessments from stored scan evidence." />
    <Panel title="Create PDF report" subtitle="Choose an assessment and report format.">
      <ErrorMessage error={scans.error} />{scans.isPending && <Loading />}
      {scans.data && !completed.length && <Empty title="No completed scans" text="A completed assessment is required before a report can be generated." to="/app/recon" cta="Configure a scan" />}
      {!!completed.length && <form className="panel-body form-stack" onSubmit={event => { event.preventDefault(); create.mutate() }}>
        <div className="form-grid"><label>Report format<select value={kind} onChange={event => setKind(event.target.value)}>
          {Object.entries(reportKinds).map(([value, label]) => <option value={value} key={value}>{label}</option>)}</select></label>
          <label>Completed scan<select required value={scanIdValue || ''} onChange={event => { setScanId(Number(event.target.value)); setBaseline(0) }}>
            <option value="">Choose a scan</option>{completed.map(scan => <option value={scan.id} key={scan.id}>{scanId(scan.id)} · {scan.name}</option>)}</select></label></div>
        {kind === 'comparison' && <label>Earlier scan with the same scope<select required value={baseline || ''} onChange={event => setBaseline(Number(event.target.value))}>
          <option value="">Choose a baseline</option>{candidates.map(scan => <option value={scan.id} key={scan.id}>{scanId(scan.id)} · {scan.name}</option>)}</select></label>}
        <ErrorMessage error={create.error} />
        <Button type="submit" disabled={create.isPending || !selected || (kind === 'comparison' && !baseline)}>
          <FileText size={17} /> {create.isPending ? 'Preparing report…' : 'Create report'}</Button>
      </form>}
    </Panel>
    <Panel title="Report library" subtitle="PDFs are generated on download from stored observations.">
      <ErrorMessage error={reports.error} />{reports.isPending && <Loading />}
      {reports.data?.length ? <Table headers={['Report', 'Scan', 'Created', 'Download']}>{reports.data.map(report => <tr key={report.id}>
        <td><strong>{report.title}</strong></td><td><Link className="text-link mono" to={'/app/scans/' + report.scan_id}>{scanId(report.scan_id)}</Link></td>
        <td>{date(report.created_at)}</td><td><a className="text-link" href={`/api/reports/${report.id}/pdf`} download><ArrowDownToLine size={15} /> PDF</a></td>
      </tr>)}</Table> : reports.data && <Empty title="No saved reports" text="Choose a completed assessment to create your first report." />}
    </Panel>
  </>
}

export function SettingsPage() {
  const query = useQuery({ queryKey: ['settings'], queryFn: () => api<{
    username: string; allowed: string[]; nmap: boolean; workers: number; max_queue: number
  }>('/settings') })
  const data = query.data
  return <>
    <Heading eyebrow="OPERATIONS / POLICY" title="Settings" description="Review the active operator, scanner availability, and administrator-managed scope." />
    <Panel title="Workspace configuration" subtitle="Effective settings for this ReconX instance">
      <ErrorMessage error={query.error} />{query.isPending && <Loading />}
      {data && <div className="panel-body"><dl className="facts"><div><dt>Operator</dt><dd>{data.username}</dd></div>
        <div><dt>Nmap executable</dt><dd><Badge value={data.nmap ? 'available' : 'unavailable'} /></dd></div>
        <div><dt>Approved IPv4 ranges</dt><dd><code>{data.allowed.join(', ')}</code></dd></div>
        <div><dt>Concurrent scans</dt><dd>{data.workers}</dd></div><div><dt>Queue capacity</dt><dd>{data.max_queue}</dd></div>
      </dl><p className="muted">Instance settings are managed through server environment variables.</p></div>}
    </Panel>
  </>
}
