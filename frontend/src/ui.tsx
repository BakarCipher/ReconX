import type { ButtonHTMLAttributes, ReactNode } from 'react'
import { Dialog, Slot } from 'radix-ui'
import { AlertCircle, ArrowRight, Inbox, LoaderCircle, X } from 'lucide-react'
import { Link } from 'react-router-dom'
import { cn } from './lib/utils'

// The shadcn Button pattern uses Radix Slot for link composition.
export function Button({ asChild, variant = 'primary', className, ...props }:
  ButtonHTMLAttributes<HTMLButtonElement> & { asChild?: boolean; variant?: 'primary' | 'outline' | 'ghost' | 'danger' }) {
  const Component = asChild ? Slot.Root : 'button'
  return <Component data-slot="button" className={cn('button', 'button-' + variant, className)} {...props} />
}

export function Brand() {
  return <Link className="brand" to="/" aria-label="BakarCipher ReconX home">
    <img src="/reconx.svg" alt="" width="36" height="36" />
    <span><strong>Recon<span>X</span></strong><small>BAKARCIPHER</small></span>
  </Link>
}

export function Heading({ eyebrow = 'WORKSPACE / INTELLIGENCE', title, description, action }:
  { eyebrow?: string; title: string; description: string; action?: ReactNode }) {
  return <div className="page-heading"><div><div className="eyebrow">{eyebrow}</div>
    <h1>{title}</h1><p>{description}</p></div>{action}</div>
}
export function Panel({ title, subtitle, action, children, className }:
  { title: string; subtitle?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={cn('panel', className)}><div className="panel-head">
    <div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div>{action}</div>{children}</section>
}
export function Empty({ title, text, to, cta }: { title: string; text: string; to?: string; cta?: string }) {
  return <div className="empty"><div className="empty-icon"><Inbox size={22} /></div>
    <h3>{title}</h3><p>{text}</p>{to && <Link className="text-link" to={to}>{cta ?? 'Get started'} <ArrowRight size={14} /></Link>}</div>
}
export function Loading() {
  return <div className="loading" role="status"><LoaderCircle size={18} className="spin" /> Loading workspace data…</div>
}
export function ErrorMessage({ error }: { error: unknown }) {
  if (!error) return null
  return <div className="error" role="alert"><AlertCircle size={17} /><span>{error instanceof Error ? error.message : String(error)}</span></div>
}
export function Badge({ value }: { value: string }) {
  return <span className={cn('badge', 'badge-' + value.toLowerCase())}><i />{value.replaceAll('_', ' ')}</span>
}
export function Modal({ open, onOpenChange, title, description, children, drawer = false }:
  { open: boolean; onOpenChange: (open: boolean) => void; title: string; description: string; children: ReactNode; drawer?: boolean }) {
  return <Dialog.Root open={open} onOpenChange={onOpenChange}><Dialog.Portal>
    <Dialog.Overlay className="overlay" /><Dialog.Content className={cn('modal', drawer && 'drawer')}>
      <div className="modal-head"><div><Dialog.Title>{title}</Dialog.Title><Dialog.Description>{description}</Dialog.Description></div>
      <Dialog.Close asChild><Button variant="ghost" aria-label="Close dialog"><X size={18} /></Button></Dialog.Close></div>
      {children}
    </Dialog.Content>
  </Dialog.Portal></Dialog.Root>
}

export function Table({ headers, children }: { headers: string[]; children: ReactNode }) {
  return <div className="table-wrap" tabIndex={0} role="region" aria-label="Scrollable data table"><table>
    <thead><tr>{headers.map(header => <th key={header} scope="col">{header}</th>)}</tr></thead>
    <tbody>{children}</tbody>
  </table></div>
}
