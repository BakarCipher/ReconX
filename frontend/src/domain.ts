import { z } from 'zod'

export const profiles = {
  quick: { name: 'Quick Discovery', desc: 'Find IPv4 hosts that respond to TCP discovery probes.' },
  standard: { name: 'Standard Recon', desc: 'Discover hosts and check common TCP ports or a custom selection.' },
  deep: { name: 'Deep Inventory', desc: 'Check a broader TCP port set and probe reachable services for versions.' },
  dns: { name: 'DNS Intelligence', desc: 'Collect records for a registered hostname or look up reverse DNS for up to 32 IPv4 addresses.' },
}

export const severities = ['informational', 'low', 'medium', 'high', 'critical'] as const
export const targetSchema = z.object({
  name: z.string().trim().min(1, 'Enter a target name.').max(100),
  address: z.string().trim().min(1, 'Enter an IPv4 address, CIDR, or hostname.').max(253),
  description: z.string().max(1000),
  environment: z.enum(['Lab', 'Development', 'Staging', 'Production']),
  authorization: z.string().trim().min(8, 'Enter at least eight characters describing the authorization.').max(500),
  approved: z.literal(true, { error: 'Confirm you are authorized to assess this target.' }),
})

export function validPorts(value: string) {
  if (!value.trim()) return true
  const ports = new Set<number>()
  for (const segment of value.split(',')) {
    const match = /^\s*(\d{1,5})(?:\s*-\s*(\d{1,5}))?\s*$/.exec(segment)
    if (!match) return false
    const start = Number(match[1])
    const end = Number(match[2] ?? match[1])
    if (start < 1 || end < start || end > 65535 || end - start >= 256) return false
    for (let port = start; port <= end; port++) ports.add(port)
    if (ports.size > 256) return false
  }
  return true
}

export const scanSchema = z.object({
  name: z.string().trim().min(1, 'Enter a scan name.').max(100),
  target_id: z.number().int().positive('Choose an authorized target.'),
  profile: z.enum(['quick', 'standard', 'deep', 'dns']),
  ports: z.string().max(1600).refine(validPorts, 'Select up to 256 TCP ports between 1 and 65535.'),
  identify: z.boolean(),
  dns: z.boolean(),
  approved: z.literal(true, { error: 'Confirm authorization for this run.' }),
})

export const date = (value?: string | null) => value
  ? new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : '—'
export const scanId = (id: number) => 'RX-' + String(id).padStart(4, '0')
export const activeScan = (status: string) => status === 'queued' || status === 'running'
export const subnet = (ip: string) => ip.split('.').slice(0, 3).join('.') + '.0/24'

export function download(name: string, data: string, type: string) {
  const url = URL.createObjectURL(new Blob([data], { type }))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function csv(rows: (string | number | null)[][]) {
  return rows.map(row => row.map(cell => {
    let value = String(cell ?? '')
    if (typeof cell === 'string' && /^[\s]*[=+@-]/.test(value)) value = "'" + value
    return '"' + value.replaceAll('"', '""') + '"'
  }).join(',')).join('\r\n')
}
