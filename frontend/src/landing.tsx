import { useState } from 'react'
import { ArrowDown, ArrowRight, Boxes, CircleDot, Fingerprint, Network, Radar, ShieldCheck } from 'lucide-react'
import { motion } from 'motion/react'
import { Link } from 'react-router-dom'
import { Brand, Button } from './ui'
import { Separator } from './components/ui/separator'

const nodes = [
  { x: 319, y: 203, icon: Radar, name: 'ReconX scanner', label: 'Controlled discovery', detail: 'A bounded worker probes only approved targets.' },
  { x: 185, y: 105, icon: ShieldCheck, name: 'Authorized scope', label: 'Scope policy', detail: 'Registration and execution both enforce the configured IPv4 boundaries.' },
  { x: 493, y: 132, icon: Boxes, name: 'Asset inventory', label: 'Observed hosts', detail: 'Track responding hosts and the services seen on each one.' },
  { x: 478, y: 314, icon: Fingerprint, name: 'Exposure evidence', label: 'Service observations', detail: 'Review evidence and distinguish reachability from potential concerns.' },
  { x: 155, y: 303, icon: Network, name: 'Network map', label: 'Logical grouping', detail: 'Explore assets by subnet and follow verified relationships when available.' },
]
const paths = ['M319 203L252 155H224L185 105', 'M319 203L375 171H435L493 132', 'M319 203L381 249H418L478 314', 'M319 203L259 241H217L155 303']

export function Blueprint() {
  const [selected, setSelected] = useState(0)
  const [playing, setPlaying] = useState(true)
  return <div className={'blueprint' + (playing ? '' : ' is-paused')}>
    <div className="blueprint-top"><span><i /> INTERACTIVE MODEL</span>
      <button type="button" aria-pressed={!playing} onClick={() => setPlaying(!playing)}>{playing ? 'Pause motion' : 'Play motion'}</button></div>
    <div className="blueprint-stage">
      <svg className="blueprint-svg" viewBox="0 0 640 420" aria-hidden="true">
        <defs>
          <radialGradient id="field"><stop stopColor="#2058d5" stopOpacity=".3" /><stop offset="1" stopColor="#122246" stopOpacity="0" /></radialGradient>
          <pattern id="dots" width="20" height="20" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" fill="#5d8dd6" opacity=".29" /></pattern>
          <linearGradient id="ray"><stop stopColor="#69a7ff" /><stop offset="1" stopColor="#2d52a0" stopOpacity=".65" /></linearGradient>
        </defs>
        <rect x="0" y="0" width="640" height="420" fill="url(#field)" />
        <rect x="0" y="0" width="640" height="420" fill="url(#dots)" />
        <g transform="translate(319 203)" fill="none" stroke="#487bc7" strokeOpacity=".27">
          <circle r="74" /><circle r="109" strokeDasharray="3 6" /><circle r="151" /><circle r="190" strokeDasharray="4 9" />
          <path d="M-205 0H205M0-191V191" strokeOpacity=".2" />
          <circle r="190" pathLength="360" className="orbit" stroke="#6bafff" strokeWidth="1.5" strokeDasharray="26 334" />
        </g>
        {paths.map((path, index) => <g key={path} fill="none">
          <path d={path} stroke="url(#ray)" strokeWidth={selected === index + 1 ? '2.5' : '1.25'} />
          <path d={path} pathLength="100" className="signal" style={{ animationDelay: `${index * -0.83}s` }} stroke="#90c4ff" strokeWidth="2.5" strokeDasharray="8 92" />
        </g>)}
        <g fill="#73a3ed"><circle cx="96" cy="169" r="2" /><circle cx="555" cy="227" r="2.5" /><circle cx="402" cy="64" r="2" /><circle cx="266" cy="352" r="2" /></g>
      </svg>
      {nodes.map(({ x, y, icon: Icon, name }, i) => <button key={name} className={`map-node node-${i}${selected === i ? ' selected' : ''}`}
        style={{ left: `${x / 6.4}%`, top: `${y / 4.2}%` }} onClick={() => setSelected(i)}
        type="button" aria-label={name} aria-pressed={selected === i}><Icon size={i === 0 ? 31 : 21} /></button>)}
      <span className="map-label">ILLUSTRATIVE TOPOLOGY</span>
    </div>
    <div className="blueprint-info" aria-live="polite"><CircleDot size={17} /><div><strong>{nodes[selected].label}</strong><span>{nodes[selected].detail}</span></div><code>{String(selected + 1).padStart(2, '0')} / 05</code></div>
  </div>
}

const capabilities = [
  { icon: Radar, number: '01', title: 'Authorized discovery', text: 'Run bounded Nmap host discovery and TCP service scans against registered networks.' },
  { icon: Network, number: '02', title: 'Topology and inventory', text: 'Explore observed assets by subnet, inspect open listeners, and trace their scan history.' },
  { icon: Fingerprint, number: '03', title: 'Exposure and evidence', text: 'Compare scan observations, review explainable findings, and export branded PDF reports.' },
]

export function Landing() {
  return <div className="landing">
    <header className="landing-nav wrap"><Brand /><nav aria-label="Product">
      <a href="#capabilities">Capabilities</a><Link to="/app/settings">Workspace</Link></nav>
      <Button variant="outline" asChild><Link to="/app">Launch ReconX <ArrowRight size={16} /></Link></Button></header>
    <main>
      <div className="hero wrap">
        <motion.div className="hero-copy" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: .35 }}>
          <div className="hero-kicker"><span /> NETWORK RECONNAISSANCE PLATFORM</div>
          <div className="hero-brand">BAKARCIPHER</div>
          <h1>RECON<span>X</span></h1>
          <h2>Advanced Network Reconnaissance<br className="desktop-break" /> &amp; Attack Surface Intelligence</h2>
          <p>Discover, map, and document your authorized network from a single workspace.</p>
          <div className="hero-actions">
            <Button asChild><Link to="/app">Launch ReconX <ArrowRight size={18} /></Link></Button>
            <Button variant="ghost" asChild><a href="#capabilities">Explore capabilities <ArrowDown size={15} /></a></Button>
          </div>
          <div className="hero-tagline"><ShieldCheck size={15} /> Discover. Analyze. Map. Secure.</div>
        </motion.div>
        <Blueprint />
      </div>
      <section className="capabilities wrap" id="capabilities">
        <div className="section-label"><span>PLATFORM CAPABILITIES</span><Separator /></div>
        <div className="cap-grid">{capabilities.map(({ icon: Icon, number, title, text }) => <article key={number}>
          <div className="cap-top"><div className="feature-icon"><Icon size={20} /></div><code>{number} /</code></div>
          <h3>{title}</h3><p>{text}</p>
        </article>)}</div>
      </section>
    </main>
    <footer className="landing-footer wrap"><span>Created by <a href="https://www.linkedin.com/in/bakarcipher/">BakarCipher</a></span><span>AUTHORIZED NETWORK ASSESSMENT</span></footer>
  </div>
}
