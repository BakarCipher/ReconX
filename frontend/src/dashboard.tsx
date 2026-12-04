import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Activity, ArrowRight, Boxes, CircleAlert, Globe2, Network, Radar, Server, ShieldCheck, Target } from 'lucide-react'
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Link } from 'react-router-dom'
import { api, type Overview, type Point } from './api'
import { Badge, Button, Empty, ErrorMessage, Heading, Loading, Panel } from './ui'
import { ChangesTable, NewScanButton, ScanRows } from './scan-pages'

const useOverview = () => useQuery({ queryKey: ['dashboard'], queryFn: () => api<Overview>('/dashboard'), refetchInterval: 5000 })
const metrics = [
  { label: 'Discovered assets', key: 'assets', icon: Boxes, tone: 'blue', hint: 'All observed IPv4 assets' },
  { label: 'Open TCP ports', key: 'ports', icon: Server, tone: 'cyan', hint: 'Latest port scan per asset' },
  { label: 'High-risk findings', key: 'high_risk', icon: CircleAlert, tone: 'rose', hint: 'High and critical severity' },
  { label: 'Completed scans', key: 'completed', icon: Activity, tone: 'green', hint: 'Saved assessments' },
] as const

function Chart({ points, area = false, caption }: { points: Point[]; area?: boolean; caption: string }) {
  const values = points.filter(point => point.count > 0)
  if (!values.length) return <div className="chart-empty"><Activity size={20} /><span>No observations to chart</span></div>
  const axes = <>
    <CartesianGrid vertical={false} stroke="#22324a" strokeDasharray="3 5" />
    <XAxis dataKey="name" stroke="#a3b3ca" axisLine={false} tickLine={false} fontSize={11} minTickGap={18} tickMargin={8} />
    <YAxis stroke="#a3b3ca" allowDecimals={false} axisLine={false} tickLine={false} fontSize={11} width={30} />
    <Tooltip cursor={{ fill: '#17263d' }} contentStyle={{ background: '#101a2a', border: '1px solid #2b405e', borderRadius: 9 }}
      itemStyle={{ color: '#b8d2ff' }} labelStyle={{ color: '#edf4ff' }} />
  </>
  return <figure className="chart" aria-label={caption}>
    <div className="visually-hidden">{points.map(item => item.name + ' ' + item.count).join(', ')}</div>
    <ResponsiveContainer width="100%" height={200}>
      {area ? <AreaChart data={points} margin={{ right: 18, top: 8 }}>
        <defs><linearGradient id={caption.replaceAll(' ', '-')} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#4289ff" stopOpacity={.35} /><stop offset="100%" stopColor="#4289ff" stopOpacity={.03} />
        </linearGradient></defs>
        {axes}<Area dataKey="count" name="Count" type="monotone" stroke="#77a9ff" strokeWidth={2}
          fill={`url(#${caption.replaceAll(' ', '-')})`} dot={{ r: 3 }} isAnimationActive={false} />
      </AreaChart> : <BarChart data={points} margin={{ right: 18, top: 8 }}>{axes}
        <Bar dataKey="count" name="Count" fill="#588df4" radius={[4, 4, 0, 0]} maxBarSize={36} isAnimationActive={false} />
      </BarChart>}
    </ResponsiveContainer>
  </figure>
}

export default function Dashboard() {
  const query = useOverview()
  const data = query.data
  const [timeline, setTimeline] = useState('discovery')
  return <>
    <Heading eyebrow="WORKSPACE / OPERATIONS CENTER" title="Overview" description="Monitor authorized reconnaissance, asset observations, and exposure from one workspace." action={<NewScanButton />} />
    <ErrorMessage error={query.error} />
    {query.isPending && <Loading />}
    {data && <>
      <section className="overview-banner"><div className="overview-emblem"><Radar size={29} /></div><div>
        <div className="eyebrow">RECONX INTELLIGENCE</div><h2>{data.completed ? 'Your network assessment workspace' : 'Ready for your first assessment'}</h2>
        <p>{data.completed ? `${data.active} hosts responded in the latest discovery runs across your targets.` :
          'Register an authorized target, choose a scan profile, and start collecting evidence.'}</p></div>
        <Button variant="outline" asChild><Link to={data.targets.length ? '/app/scans' : '/app/targets'}>
          {data.targets.length ? 'View scan activity' : 'Manage targets'} <ArrowRight size={15} /></Link></Button></section>
      <div className="metric-grid">{metrics.map(({ label, key, icon: Icon, tone, hint }) =>
        <div className="metric" key={key}><div><div className={'metric-icon tone-' + tone}><Icon size={18} /></div><span>{label}</span></div>
          <strong>{data[key].toLocaleString()}</strong><small>{hint}</small></div>)}</div>
      <div className="mini-metrics">{[
        { name: 'Active hosts', value: data.active, icon: Radar },
        { name: 'Unique service labels', value: data.unique_services, icon: Globe2 },
        { name: 'Running scans', value: data.running, icon: Activity },
        { name: 'Assets first seen today (UTC)', value: data.new_assets, icon: Network },
      ].map(({ name, value, icon: Icon }) => <div key={name}><Icon size={15} /><span>{name}</span><strong>{value}</strong></div>)}</div>
      <div className="dashboard-grid">
        <Panel title="Observation trends" subtitle={timeline === 'discovery' ? 'Assets first observed by date' : 'Scans created by date'}
          action={<select value={timeline} aria-label="Timeline metric" onChange={event => setTimeline(event.target.value)}>
            <option value="discovery">Asset discovery</option><option value="activity">Scan activity</option></select>}>
          <Chart points={timeline === 'discovery' ? data.discovery : data.activity} area caption="Observation trends" />
        </Panel>
        <Panel title="Authorized targets" subtitle="Recently registered scope"
          action={<Link className="text-link" to="/app/targets">View all <ArrowRight size={13} /></Link>}>
          {data.targets.length ? <div className="target-list">{data.targets.map(target => <Link key={target.id} to={'/app/recon?target=' + target.id}>
            <Target size={16} /><span><strong>{target.name}</strong><small><code>{target.address}</code></small></span><Badge value={target.environment} />
          </Link>)}</div> : <Empty title="No targets registered" text="Define a scope to begin discovery." to="/app/targets" cta="Manage targets" />}
        </Panel>
      </div>
      <Panel title="Recent scans" subtitle="Latest activity across registered targets" action={<Link className="text-link" to="/app/scans">Scan manager <ArrowRight size={13} /></Link>}>
        {data.recent_scans.length ? <ScanRows scans={data.recent_scans} /> :
          <Empty title="No scans have run" text="Completed, running, and queued assessments appear here." to="/app/recon" cta="Configure a scan" />}
      </Panel>
      {!!data.completed && <div className="dashboard-grid three">
        <Panel title="Service distribution" subtitle="Top observed TCP service labels"><Chart points={data.services} caption="Service distribution" /></Panel>
        <Panel title="Port distribution" subtitle="Top open TCP port numbers"><Chart points={data.port_distribution} caption="Port distribution" /></Panel>
        <Panel title="Risk distribution" subtitle="Latest findings per asset"><Chart points={data.severity} caption="Risk distribution" /></Panel>
      </div>}
    </>}
  </>
}

export function Surface() {
  const query = useOverview()
  const data = query.data
  const changeCount = data?.changes.reduce<Record<string, number>>((counts, item) => {
    counts[item.kind] = (counts[item.kind] ?? 0) + 1
    return counts
  }, {})
  return <>
    <Heading eyebrow="INTELLIGENCE / EXPOSURE" title="Attack Surface" description="Review exposed services and observed changes across comparable scans."
      action={<Button variant="outline" asChild><Link to="/app/findings">Review findings <ArrowRight size={15} /></Link></Button>} />
    <ErrorMessage error={query.error} />{query.isPending && <Loading />}
    <div className="notice"><ShieldCheck size={21} /><div><strong>How ReconX classifies risk</strong>
      <p>Open listeners are informational. Common management or data ports are low severity. Probe-identified legacy protocols are medium potential concerns. High and critical are reserved for evidence this scanner does not collect.</p></div></div>
    {data && <><div className="dashboard-grid">
      <Panel title="Exposed services" subtitle="Port-based labels and probe identifications"><Chart points={data.services} caption="Exposed services" /></Panel>
      <Panel title="Severity distribution" subtitle="Latest findings per asset"><Chart points={data.severity} caption="Severity distribution" /></Panel>
    </div>
      <Panel title="Attack surface changes" subtitle={data.comparison.length ? 'Latest comparable discovery runs for the same target' : 'Two comparable scans are needed'}>
        {data.comparison.length ? <><Chart points={Object.entries(changeCount ?? {}).map(([name, count]) => ({ name, count }))} caption="Attack surface changes" />
          <ChangesTable changes={data.changes} /></> : <Empty title="No comparable scans yet" text="Repeat the same network scan profile and TCP coverage against the same authorized scope." to="/app/recon" cta="Configure a scan" />}
      </Panel></>}
  </>
}
