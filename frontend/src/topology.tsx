import { useMemo, useState } from 'react'
import { Background, Controls, MiniMap, ReactFlow, ReactFlowProvider, useReactFlow, type Node, type NodeProps } from '@xyflow/react'
import { ArrowDownToLine, Box, Boxes, Monitor, Network, Router, Server } from 'lucide-react'
import '@xyflow/react/dist/style.css'
import { type Asset } from './api'
import { download, severities, subnet } from './domain'
import { AssetDrawer, openPorts, useAssets } from './inventory'
import { Badge, Button, Empty, ErrorMessage, Heading, Loading, Panel } from './ui'

const WIDTH = 208
const COLUMN = 226
const ROW = 92
const PAGE_SIZE = 180
type AssetNode = Node<{ asset: Asset }, 'asset'>
type SubnetNode = Node<{ label: string }, 'subnet'>
type MapNode = AssetNode | SubnetNode

function HostTile({ data }: NodeProps<AssetNode>) {
  const role = data.asset.device_type?.toLowerCase() ?? ''
  const Icon = /router|switch|firewall/.test(role) ? Router : /workstation|desktop/.test(role) ? Monitor :
    /server/.test(role) ? Server : Box
  return <button className="host-tile nodrag nopan" aria-label={'Open asset ' + data.asset.ip}>
    <span className="host-tile-icon"><Icon size={17} /></span>
    <span><code>{data.asset.ip}</code><small>{data.asset.hostname ?? data.asset.device_type ?? 'Unclassified device'}</small>
      <span className="tile-meta"><Badge value={data.asset.risk} /><span>{openPorts(data.asset).length} open</span></span></span>
  </button>
}
function SubnetLabel({ data }: NodeProps<SubnetNode>) {
  return <div className="subnet-node"><Boxes size={17} />{data.label}</div>
}
const nodeTypes = { asset: HostTile, subnet: SubnetLabel }
const xml = (value: string) => value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')

function exportMap(nodes: MapNode[]) {
  const right = Math.max(0, ...nodes.map(node => node.position.x + WIDTH)) + 24
  const bottom = Math.max(0, ...nodes.map(node => node.position.y + ROW)) + 30
  const content = nodes.map(node => {
    const { x, y } = node.position
    if (node.type === 'subnet') return `<text x="${x}" y="${y + 22}" fill="#a8c8ff">${xml(node.data.label)}</text>`
    if (node.type !== 'asset') return ''
    const asset = node.data.asset
    return `<g transform="translate(${x},${y})"><rect width="208" height="78" rx="8" fill="#101c30" stroke="#30435d"/><text x="12" y="25" fill="#fff">${xml(asset.ip)}</text><text x="12" y="54" fill="#b5c5dd" font-size="11">${openPorts(asset).length} open TCP · ${xml(asset.risk)}</text></g>`
  }).join('')
  download('reconx-logical-topology.svg', `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${right} ${bottom}" width="${right}" height="${bottom}" font-family="monospace" font-size="14"><rect width="100%" height="100%" fill="#080e1c"/><text x="18" y="23" fill="#eaf1ff">RECONX / LOGICAL SUBNET GROUPING</text>${content}</svg>`, 'image/svg+xml')
}

function TopologyView() {
  const query = useAssets()
  const [search, setSearch] = useState('')
  const [risk, setRisk] = useState('all')
  const [group, setGroup] = useState('all')
  const [page, setPage] = useState(0)
  const [selected, setSelected] = useState<Asset>()
  const flow = useReactFlow<MapNode>()
  const subnets = useMemo(() => [...new Set((query.data ?? []).map(asset => subnet(asset.ip)))].sort(), [query.data])
  const matching = useMemo(() => (query.data ?? []).filter(asset => (risk === 'all' || asset.risk === risk) &&
    (group === 'all' || subnet(asset.ip) === group) &&
    (asset.ip + ' ' + (asset.hostname ?? '')).toLowerCase().includes(search.trim().toLowerCase()))
    .sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true })), [query.data, risk, group, search])
  const pages = Math.ceil(matching.length / PAGE_SIZE)
  const current = Math.min(page, Math.max(0, pages - 1))
  const nodes = useMemo(() => {
    const groups = new Map<string, Asset[]>()
    for (const asset of matching.slice(current * PAGE_SIZE, (current + 1) * PAGE_SIZE)) {
      const key = subnet(asset.ip)
      const list = groups.get(key) ?? []
      list.push(asset)
      groups.set(key, list)
    }
    const result: MapNode[] = []
    let y = 48
    for (const [label, assets] of groups) {
      result.push({ id: label, type: 'subnet', position: { x: 18, y }, data: { label }, focusable: false })
      y += 42
      assets.forEach((asset, i) => result.push({ id: asset.ip, type: 'asset', data: { asset },
        position: { x: 18 + (i % 5) * COLUMN, y: y + Math.floor(i / 5) * ROW } }))
      y += Math.ceil(assets.length / 5) * ROW + 21
    }
    return result
  }, [matching, current])
  return <>
    <Heading eyebrow="INTELLIGENCE / NETWORK MAP" title="Network Topology" description="Explore observed IPv4 assets by logical subnet. Host tiles open the underlying scan evidence."
      action={<Button variant="outline" disabled={!nodes.length} onClick={() => exportMap(nodes)}><ArrowDownToLine size={16} /> Export current map</Button>} />
    <Panel title="Logical network map" subtitle={`${matching.length} matching assets · grouping by /24 address prefix`}>
      <div className="filter-bar">
        <input aria-label="Search topology" placeholder="Search IP or hostname…" value={search} onChange={event => { setSearch(event.target.value); setPage(0) }} />
        <select aria-label="Topology severity" value={risk} onChange={event => { setRisk(event.target.value); setPage(0) }}>
          <option value="all">All severities</option>{severities.map(item => <option key={item}>{item}</option>)}</select>
        <select aria-label="Topology subnet" value={group} onChange={event => { setGroup(event.target.value); setPage(0) }}>
          <option value="all">All subnets</option>{subnets.map(item => <option key={item}>{item}</option>)}</select>
        <Button variant="outline" disabled={!nodes.length} onClick={() => flow.fitView({ padding: .17 })}>Fit map</Button>
      </div>
      <ErrorMessage error={query.error} />{query.isPending && <Loading />}
      {query.data && <div className="flow">
        {!!nodes.length && <ReactFlow<MapNode> nodes={nodes} edges={[]} nodeTypes={nodeTypes} colorMode="dark" fitView
          minZoom={.12} maxZoom={2} nodesDraggable={false} nodesConnectable={false} elementsSelectable={false}
          onNodeClick={(_, node) => { if (node.type === 'asset') setSelected(node.data.asset) }}
          onlyRenderVisibleElements proOptions={{ hideAttribution: false }} fitViewOptions={{ padding: .17 }}>
          <Background color="#273f63" gap={22} /><Controls showInteractive={false} />
          <MiniMap nodeColor={node => node.type === 'asset' ? '#638df7' : '#364a67'} pannable zoomable />
        </ReactFlow>}
        {!nodes.length && <Empty title="No matching topology assets" text="Run discovery or adjust your filters to display observed assets." to="/app/recon" cta="Configure a scan" />}
      </div>}
      {pages > 1 && <div className="pagination"><span>Page {current + 1} of {pages}</span>
        <Button variant="outline" disabled={current === 0} onClick={() => setPage(current - 1)}>Previous</Button>
        <Button variant="outline" disabled={current === pages - 1} onClick={() => setPage(current + 1)}>Next</Button></div>}
      <div className="flow-note"><Network size={16} /> Subnet labels show logical groupings. Physical links require independent evidence.</div>
    </Panel>
    <AssetDrawer asset={selected} close={() => setSelected(undefined)} showSubnet={selected ? () => {
      setGroup(subnet(selected.ip))
      setSearch('')
      setRisk('all')
      setPage(0)
      setSelected(undefined)
    } : undefined} />
  </>
}

export default function Topology() {
  return <ReactFlowProvider><TopologyView /></ReactFlowProvider>
}
