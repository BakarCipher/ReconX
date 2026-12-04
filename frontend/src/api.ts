export class ApiError extends Error {
  constructor(readonly status: number, message: string) { super(message) }
}
export async function api<T>(path: string, body?: unknown): Promise<T> {
  const response = await fetch('/api' + path, body === undefined ? undefined : {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-ReconX-Request': '1' },
    body: JSON.stringify(body),
  })
  if (!response.ok) {
    const detail = await response.json().then(value => value.detail).catch(() => null)
    const message = Array.isArray(detail) ? detail.map(item => (
      [item.loc?.slice(1).join(' '), item.msg].filter(Boolean).join(' · ')
    )).join('. ') : detail
    throw new ApiError(response.status, typeof message === 'string' ? message : 'Unable to reach the ReconX API.')
  }
  return response.json()
}

export type ScanStatus = 'queued' | 'running' | 'completed' | 'cancelled' | 'failed'
export type Profile = 'quick' | 'standard' | 'deep' | 'dns'
export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical'
export type Target = {
  id: number; name: string; address: string; description: string; environment: string; created_at: string
  restrictions: string[]; authorization: string
}
export type Service = { name: string | null; product: string | null; version: string | null; method: string | null; confidence: number | null }
export type Port = { id: number; number: number; protocol: string; state: string; reason: string | null; service: Service | null }
export type Finding = {
  id: number; port_id: number; title: string; severity: Severity; category: string
  evidence: string; explanation: string; mitigation: string; detected_at: string
}
export type Host = {
  id: number; ip: string; hostname: string | null; mac: string | null; vendor: string | null
  status: string; reason: string | null; observed_at: string; scan_id: number; ports: Port[]; findings: Finding[]
}
export type Asset = Host & {
  first_seen: string; last_seen: string; risk: Severity; port_scan_id: number | null
  device_type: string | null; os_type: string | null
  history: { id: number; name: string; at: string; profile: Profile }[]
}
export type Scan = {
  id: number; target_id: number; target: string; name: string; profile: Profile; ports: string; identify: boolean
  dns: boolean; status: ScanStatus; created_at: string; started_at: string | null; finished_at: string | null
  scope: string[] | null; error: string | null
}
export type Dns = { id: number; scan_id: number; query: string; kind: string; value: string; ttl: number; scan_name: string }
export type ScanDetails = Scan & { events: { id: number; at: string; message: string }[]; hosts: Host[]; dns_records: Dns[] }
export type Point = { name: string; count: number }
export type Change = { kind: string; ip: string; detail: string }
export type Overview = {
  assets: number; active: number; ports: number; unique_services: number; high_risk: number
  completed: number; running: number; new_assets: number; targets: Target[]; recent_scans: Scan[]
  discovery: Point[]; activity: Point[]; services: Point[]; port_distribution: Point[]; severity: Point[]
  changes: Change[]; comparison: number[]
}
export type Report = { id: number; title: string; scan_id: number; baseline_id: number | null; created_at: string }

