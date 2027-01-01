// The reads of the gatekeeper's API (lib/screen.ts: what a route names, PageHandle.reads) and their hooks. A mounted
// query does not read again by itself: the screen does, all its reads in one change. Errors that the API words
// (ApiError) are not retried. An application adds its own keys next to `qk` (a multi-module hub: setup, status, …).

import { hashKey, QueryClient, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api, ApiError, OfflineError, seg } from './api'
import { FRESH_MS, optional, refresh, type Named, type Read } from './screen'
import type { Account, AdminAccount, AuditEntry, Connection, ConsentTxn, DeviceLink, Me, Passkey, Session, TokenInfo } from './types'

export function makeQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: FRESH_MS,
        refetchOnMount: false,
        refetchOnWindowFocus: false,
        refetchOnReconnect: false,
        // A refusal is the answer the page shows, until the screen is read again.
        retryOnMount: false,
        retry: (n, err) => !(err instanceof ApiError) && !(err instanceof OfflineError) && n < 1,
      },
      mutations: { retry: false },
    },
  })
}

export const qk = {
  me: ['me'] as const,
  account: ['account'] as const,
  connections: ['connections'] as const,
  passkeys: ['passkeys'] as const,
  sessions: ['sessions'] as const,
  deviceLinks: ['device-links'] as const,
  accountAudit: ['audit', 'account'] as const,
  txn: (txn: string) => ['txn', txn] as const,
  token: (token: string) => ['token', token] as const,
  adminAccounts: ['admin', 'accounts'] as const,
  adminAudit: ['audit', 'admin'] as const,
}

/** meQuery is who is signed in. Its refusal (no session) is an answer too: the screen that shows next does not ask again. */
export const meQuery = { queryKey: qk.me, queryFn: () => api.get<Me>('/me'), staleTime: 60_000, retryOnMount: false }

/** accountQuery is the person's account: the family, its people and what the application adds. */
export const accountQuery = { queryKey: qk.account, queryFn: () => api.get<Account>('/account') }

/** connectionsQuery is the assistants' connections the person sees. */
export const connectionsQuery = { queryKey: qk.connections, queryFn: async () => (await api.get<Connection[] | null>('/account/connections')) ?? [] }

export const passkeysQuery = { queryKey: qk.passkeys, queryFn: async () => (await api.get<Passkey[] | null>('/me/passkeys')) ?? [] }

/** sessionsQuery is GET /api/me/sessions: the person's own sessions, the current one first; null: the server has no such list. */
export const sessionsQuery = optional({ queryKey: qk.sessions, queryFn: async () => (await api.get<Session[] | null>('/me/sessions')) ?? [] })

/** deviceLinksQuery is the person's pending device links; null: auth.Options.DeviceLinks is off. */
export const deviceLinksQuery = optional({ queryKey: qk.deviceLinks, queryFn: async () => (await api.get<DeviceLink[] | null>('/me/device-links')) ?? [] })

export const adminAccountsQuery = { queryKey: qk.adminAccounts, queryFn: async () => (await api.get<AdminAccount[] | null>('/admin/accounts')) ?? [] }

/** txnQuery is a consent request; it is asked for once. */
export const txnQuery = (txn: string) => ({ queryKey: qk.txn(txn), queryFn: () => api.get<ConsentTxn>(`/oauth/txn/${seg(txn)}`), staleTime: Infinity })

/** tokenQuery is what a one-time link is (POST /api/auth/token, which does not use it up). */
export const tokenQuery = (token: string) => ({ queryKey: qk.token(token), queryFn: () => api.post<TokenInfo>('/auth/token', { token }), staleTime: Infinity, retry: false })

/**
 * signedIn reads who just signed in, and forgets every other answer: it was refused before, or it was for the person who
 * was signed in then. Only the one-time link of the page stays.
 */
export async function signedIn(qc: QueryClient) {
  qc.removeQueries({ predicate: (q) => q.queryHash !== hashKey(qk.me) && q.queryKey[0] !== qk.token('')[0] })
  await qc.fetchQuery({ ...meQuery, staleTime: 0 })
}

/**
 * forgetPerson drops who was signed in before, for a page that reads again after a sign-in: should that fail, their name
 * is not there. A refusal stays until there is an answer.
 */
export function forgetPerson(qc: QueryClient) {
  for (const queryKey of [qk.me, qk.account]) {
    const q = qc.getQueryCache().find({ queryKey, exact: true })
    q?.setState({ data: undefined, dataUpdatedAt: 0, status: q.state.error ? 'error' : 'pending' })
  }
}

/** readAgain is «Retry» while there is no frame: all of the frame is read again, and what the page was refused is forgotten. */
export function readAgain(qc: QueryClient, frame: Named) {
  qc.removeQueries({ type: 'inactive', predicate: (q) => q.state.status === 'error' && q.state.data === undefined })
  return refresh(qc, frame, { pick: () => true, own: true })
}

/** signedOut drops every answer of the person who was signed in; that nobody is signed in now is known, so no screen asks. */
export function signedOut(qc: QueryClient) {
  qc.clear()
  const error = new ApiError(401, 'no_session', '')
  qc.getQueryCache().build(qc, qc.defaultQueryOptions(meQuery)).setState({ status: 'error', error, errorUpdatedAt: Date.now() })
}

export function useMe(enabled = true) {
  return useQuery({ ...meQuery, enabled })
}

/** useAccount reads GET /api/account; an application reads its own fields with a wider type (useAccount<T>()). */
export function useAccount<T extends Account = Account>() {
  return useQuery({ ...accountQuery, queryFn: accountQuery.queryFn as () => Promise<T> })
}

export const useConnections = () => useQuery(connectionsQuery)
export const usePasskeys = () => useQuery(passkeysQuery)
export const useSessions = () => useQuery(sessionsQuery)
export const useDeviceLinks = () => useQuery(deviceLinksQuery)
export const useAdminAccounts = () => useQuery(adminAccountsQuery)
export const useTxn = (txn: string) => useQuery({ ...txnQuery(txn), enabled: txn !== '' })

export const AUDIT_PAGE = 50

/** auditList accepts a bare array or an object holding one ({entries} or {items}). */
function auditList(v: unknown): AuditEntry[] {
  if (Array.isArray(v)) return v as AuditEntry[]
  if (v && typeof v === 'object') {
    const o = v as { entries?: unknown; items?: unknown }
    if (Array.isArray(o.entries)) return o.entries as AuditEntry[]
    if (Array.isArray(o.items)) return o.items as AuditEntry[]
  }
  return []
}

/** AuditLog is the log as far as the person has read it, the newest first; `more`: there are older entries. */
export interface AuditLog {
  entries: AuditEntry[]
  more: boolean
}

type AuditScope = 'account' | 'admin'
const auditKey = (scope: AuditScope) => (scope === 'account' ? qk.accountAudit : qk.adminAudit)
const auditPage = async (scope: AuditScope, before?: string) => auditList(await api.get<unknown>(`/${scope}/audit`, { query: { before, limit: AUDIT_PAGE } }))

/** auditQuery is the account's (or, for the superadmin, the system's) audit log: its newest entries over those read before. */
export const auditQuery = (scope: AuditScope): Read<AuditLog> => ({
  queryKey: auditKey(scope),
  queryFn: async ({ client }) => {
    const entries = await auditPage(scope)
    const held = client.getQueryData<AuditLog>(auditKey(scope))
    const last = held ? held.entries.findIndex((e) => e.id === entries[entries.length - 1]?.id) : -1
    if (held && last >= 0) return { entries: [...entries, ...held.entries.slice(last + 1)], more: held.more }
    return { entries, more: entries.length === AUDIT_PAGE }
  },
})

/** useAudit is auditQuery, and `older` adds the page of older entries. */
export function useAudit(scope: AuditScope) {
  const qc = useQueryClient()
  const log = useQuery(auditQuery(scope))
  const [loading, setLoading] = useState(false)
  const older = async () => {
    setLoading(true)
    try {
      const entries = await auditPage(scope, log.data?.entries.at(-1)?.id)
      qc.setQueryData<AuditLog>(auditKey(scope), (l) => l && { entries: [...l.entries, ...entries], more: entries.length === AUDIT_PAGE })
    } finally {
      setLoading(false)
    }
  }
  return { ...log, older, loadingOlder: loading }
}
