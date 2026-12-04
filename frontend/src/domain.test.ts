import { describe, expect, it } from 'vitest'
import { activeScan, csv, scanId, scanSchema, subnet, validPorts } from './domain'

describe('scan configuration and exports', () => {
  it('limits ranges to 256 unique TCP ports', () => {
    expect(validPorts('')).toBe(true)
    expect(validPorts('1-256, 80')).toBe(true)
    expect(validPorts('1-257')).toBe(false)
    expect(validPorts('1-256, 65535')).toBe(false)
    expect(validPorts('1, --script')).toBe(false)
  })
  it('requires explicit scan authorization', () => {
    const fields = { name: 'Lab', target_id: 1, profile: 'quick', ports: '', identify: false, dns: false }
    expect(scanSchema.safeParse({ ...fields, approved: false }).success).toBe(false)
    expect(scanSchema.safeParse({ ...fields, approved: true }).success).toBe(true)
  })
  it('quotes CSV cells and neutralizes formulas', () => {
    expect(csv([['10.0.0.1', 'alpha,"beta"', '=1+1']])).toBe('"10.0.0.1","alpha,""beta""","\'=1+1"')
    expect(subnet('192.168.1.10')).toBe('192.168.1.0/24')
    expect(scanId(42)).toBe('RX-0042')
    expect(activeScan('running')).toBe(true)
    expect(activeScan('completed')).toBe(false)
  })
})
