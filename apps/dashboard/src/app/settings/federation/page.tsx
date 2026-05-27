'use client'

// Settings → Federation page (F3, #22). Super_admin-gated view of this
// Edge's pairing with a Vantage control server. Tenant admins can't reach
// it — they see the read-only Network indicator on Settings → General.
//
// Disconnect/unpair is an F6 feature; the button here is a stub that
// explains what's coming. Re-pairing a running Edge from settings is also
// F6/F7 — for F3, pairing happens in the setup wizard.

import { useCallback, useEffect, useState } from 'react'
import { Button } from '@/components/ui/button'
import { toast } from 'sonner'
import api, { federationApi, type FederationStatus } from '@/lib/api'
import AuthGuard from '@/components/AuthGuard'
import DashboardShell from '@/components/layout/DashboardShell'
import { PageHeader, Section } from '@/components/ui/page'
import { StatusDot } from '@/components/ui/status'
import { ConfirmDialog } from '@/components/ui/sheet'
import { Copy } from 'lucide-react'

// Go marshals a zero time.Time as 0001-01-01T00:00:00Z; treat that (and
// empty) as "no value".
function relPast(iso: string): string {
  if (!iso || iso.startsWith('0001-01-01')) return 'never'
  const t = new Date(iso).getTime()
  if (isNaN(t)) return '—'
  const delta = Math.floor((Date.now() - t) / 1000)
  if (delta < 0) return 'just now'
  if (delta < 60) return `${delta}s ago`
  if (delta < 3600) return `${Math.floor(delta / 60)}m ago`
  if (delta < 86400) return `${Math.floor(delta / 3600)}h ago`
  return `${Math.floor(delta / 86400)}d ago`
}

function relFuture(iso: string): string {
  if (!iso || iso.startsWith('0001-01-01')) return '—'
  const t = new Date(iso).getTime()
  if (isNaN(t)) return '—'
  const delta = Math.floor((t - Date.now()) / 1000)
  if (delta <= 0) return 'expired'
  if (delta < 3600) return `in ${Math.floor(delta / 60)}m`
  if (delta < 86400) return `in ${Math.floor(delta / 3600)}h`
  return `in ${Math.floor(delta / 86400)}d`
}

export default function FederationSettingsPage() {
  const [role, setRole] = useState('')
  const [status, setStatus] = useState<FederationStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [showDisconnect, setShowDisconnect] = useState(false)

  // Single load path: resolve role, then (for super_admin) fetch status.
  // One loading flag, always cleared in finally — a failed /users/me no
  // longer strands the page on a spinner (codex round-4 #2). Retry re-runs.
  const load = useCallback(async () => {
    setError(null)
    setLoading(true)
    try {
      const me = await api.get<{ role: string }>('/users/me')
      setRole(me.data.role)
      if (me.data.role === 'super_admin') {
        setStatus(await federationApi.status())
      }
    } catch {
      setError('Unable to load federation settings. Please retry.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const copyURL = () => {
    if (!status?.vantage_url) return
    navigator.clipboard.writeText(status.vantage_url)
    toast.success('Vantage URL copied')
  }

  // Gate the privileged view on a RESOLVED role: while loading or on a
  // failed /users/me, never fall through to the super-admin federation view
  // (codex round 4).
  if (loading) {
    return (
      <AuthGuard>
        <DashboardShell>
          <PageHeader title="Federation" />
          <Section title="Federation">
            <p className="text-sm text-white/50">Loading…</p>
          </Section>
        </DashboardShell>
      </AuthGuard>
    )
  }

  if (error) {
    return (
      <AuthGuard>
        <DashboardShell>
          <PageHeader title="Federation" />
          <Section title="Federation">
            <p className="text-sm text-rose-300">{error}</p>
            <Button size="sm" variant="outline" className="mt-3" onClick={load}>
              Retry
            </Button>
          </Section>
        </DashboardShell>
      </AuthGuard>
    )
  }

  if (role !== 'super_admin') {
    return (
      <AuthGuard>
        <DashboardShell>
          <PageHeader title="Federation" />
          <Section title="Federation">
            <p className="text-sm text-white/55">Federation is managed by your administrator.</p>
          </Section>
        </DashboardShell>
      </AuthGuard>
    )
  }

  return (
    <AuthGuard>
      <DashboardShell>
        <PageHeader
          title="Federation"
          description="Pairing status with a VaporwareRMM Vantage control server (#22)."
        />

        <Section title="Vantage pairing">
          {loading ? (
            <p className="text-sm text-white/50">Loading…</p>
          ) : status?.paired ? (
            <div className="space-y-4">
              {(() => {
                const recovery = status.status === 'manual_recovery_required'
                return (
                  <>
                    <div className="flex items-center gap-2">
                      <StatusDot
                        tone={recovery ? 'danger' : status.connected ? 'online' : 'warn'}
                        pulse={status.connected && !recovery}
                      />
                      <span
                        className={`text-sm font-medium ${recovery ? 'text-rose-300' : status.connected ? 'text-emerald-300' : 'text-amber-300'}`}
                      >
                        {recovery ? 'Manual repair required' : status.connected ? 'Paired' : 'Disconnected from Vantage'}
                      </span>
                    </div>
                    {recovery && (
                      <div className="rounded-lg border border-rose-500/30 bg-rose-500/[0.06] p-3 text-xs text-rose-200/90 leading-relaxed">
                        A token rotation could not be saved, so federation has stopped. Re-pair this Edge with a
                        fresh enrollment bundle (revoke the floating token at Vantage first). See server logs for
                        the affected token reference.
                      </div>
                    )}
                  </>
                )
              })()}
              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div className="bg-white/[0.02] rounded-lg border border-white/[0.04] px-3 py-2 sm:col-span-2">
                  <dt className="text-[10px] uppercase tracking-wider text-white/35">Vantage URL</dt>
                  <dd className="mt-0.5 flex items-center gap-2">
                    <span className="font-mono text-white/85 break-all">{status.vantage_url || '—'}</span>
                    {status.vantage_url && (
                      <button onClick={copyURL} className="text-white/40 hover:text-white shrink-0" title="Copy">
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </dd>
                </div>
                <Field label="Tenant" value={status.tenant_id || '—'} mono />
                <Field label="Last successful sync" value={relPast(status.last_sync)} />
                <Field label="Edge token expires" value={relFuture(status.token_expires_at)} />
                {status.last_error && (
                  <Field
                    label={`Last error (${relPast(status.last_error_at)})`}
                    value={status.last_error}
                    valueClassName="text-rose-300"
                  />
                )}
              </dl>
              <Button size="sm" variant="outline" onClick={() => setShowDisconnect(true)}>
                Disconnect from Vantage
              </Button>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex items-center gap-2">
                <StatusDot tone="muted" />
                <span className="text-sm text-white/55">Standalone</span>
              </div>
              <p className="text-xs text-white/45 leading-relaxed">
                This Edge is not paired with a Vantage. Operators manage it directly via this dashboard.
                To federate, ask an MSP for an enrollment bundle and use the setup wizard&apos;s
                Pair with Vantage step.
              </p>
            </div>
          )}
        </Section>

        <ConfirmDialog
          open={showDisconnect}
          onClose={() => setShowDisconnect(false)}
          onConfirm={() => {
            setShowDisconnect(false)
            toast.info('Disconnect from Vantage lands in F6.')
          }}
          title="Disconnect from Vantage?"
          description="This will stop federation but keep Edge operational. Re-pair later with a fresh enrollment bundle."
          confirmLabel="Disconnect"
        />
      </DashboardShell>
    </AuthGuard>
  )
}

function Field({
  label,
  value,
  mono,
  valueClassName,
}: {
  label: string
  value: string
  mono?: boolean
  valueClassName?: string
}) {
  return (
    <div className="bg-white/[0.02] rounded-lg border border-white/[0.04] px-3 py-2">
      <dt className="text-[10px] uppercase tracking-wider text-white/35">{label}</dt>
      <dd className={`mt-0.5 text-white/85 ${mono ? 'font-mono' : ''} ${valueClassName || ''}`}>{value}</dd>
    </div>
  )
}
