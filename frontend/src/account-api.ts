import { useQuery } from '@tanstack/react-query'
import { api } from './api'

export type SessionUser = { username: string; role: 'ADMIN' | 'USER'; email_verified: boolean; verification_required: boolean; can_scan: boolean }
export type Account = {
  id: number; username: string; full_name: string | null; email: string | null; role: 'ADMIN' | 'USER'
  account_status: 'active' | 'suspended'; email_verified_at: string | null; created_at: string | null; last_login_at: string | null
}
export type Delivery = 'local' | 'smtp' | 'sent' | 'disabled' | 'unavailable'
export type AuthOptions = { delivery: Delivery; registration_enabled: boolean }
export type AuthEvent = { id: number; action: string; at: string; client: string | null; user_id?: number | null; actor_id?: number | null }

export const useSession = () => useQuery({
  queryKey: ['session'], queryFn: () => api<SessionUser>('/session'), refetchInterval: 30000,
})
export const useAuthOptions = () => useQuery({
  queryKey: ['auth-options'], queryFn: () => api<AuthOptions>('/auth/options'),
})

export function deliveryMessage(delivery: Delivery) {
  if (delivery === 'local') return 'Local development mode. Ask the server operator to open your verification message in the private ReconX outbox.'
  if (delivery === 'sent') return 'Verification email accepted by the mail provider. Check your inbox for the link.'
  return 'Verification delivery is unavailable. You can retry from your profile after the administrator configures email.'
}

export function safeReturn(value: string | null): string {
  if (!value || !value.startsWith('/') || value.includes('\\') || /[\x00-\x20]/.test(value)) return '/dashboard'
  try {
    const base = 'https://reconx.invalid'
    const url = new URL(value, base)
    if (url.origin !== base || url.hash || /%[25][cf]/i.test(url.pathname)) return '/dashboard'
    if (url.pathname === '/dashboard' || /^\/app(?:\/[-\w]+)*\/?$/.test(url.pathname) ||
        ['/settings/profile', '/settings/security', '/admin/users'].includes(url.pathname)) return url.pathname + url.search
  } catch { /* Invalid URLs return to the dashboard. */ }
  return '/dashboard'
}

export function passwordStrength(value: string) {
  const length = [...value].length
  const groups = [/\p{Ll}/u, /\p{Lu}/u, /\p{Nd}/u, /[^\p{L}\p{N}\s]/u].filter(test => test.test(value)).length
  const words = value.trim().split(/\s+/).filter(word => [...word].length >= 2).length
  const valid = length >= 14 && length <= 256 && new Set(value).size >= 6 && (groups >= 3 || (length >= 20 && words >= 3))
  const score = value.length === 0 ? 0 : valid ? (length >= 20 ? 4 : 3) : length >= 9 ? 2 : 1
  return { valid, score, label: ['No password entered', 'Weak', 'Fair', 'Strong', 'Very strong'][score] }
}
export const passwordHint = 'Use 14+ characters and three character types, or 20+ characters with three words.'
export const validEmail = (email: string) => /^\S+@\S+\.\S+$/u.test(email.trim()) && email.trim().length <= 254
export const validUsername = (name: string) => /^[a-zA-Z0-9_.-]{3,64}$/.test(name.trim())
export const validFullName = (name: string) => name.trim().length >= 2 && name.trim().length <= 100 &&
  /\p{L}/u.test(name) && !/[\x00-\x1f\x7f]/.test(name)

