import { vi } from 'vitest'
import type {
  Account,
  AdminAccount,
  Connection,
  CreatedDeviceLink,
  CreatedRecovery,
  DeviceLink,
  Me,
  Member,
  Passkey,
  RecoveryLink,
  Session,
  TokenInfo,
} from '../lib/types'

// A mock hub for the screens of docs/NATIVE.md (v0.5.0), at the fetch level like the package's other tests: the
// account API with sessions, device links, recovery links and the recovery notice, as the contract gives them —
// methods, paths, statuses, error codes and JSON. It keeps state, so a write shows in the next read, and it records
// every call. Step-up is a flag: the routes that need one answer 403 step_up_required until /api/auth/stepup/finish.

export interface Call {
  method: string
  url: string
  body: unknown
}

export interface HubState {
  me: Me
  account: Account
  passkeys: Passkey[]
  /** null: the server has no sessions list (404), as an application with an older route table */
  sessions: Session[] | null
  /** null: auth.Options.DeviceLinks is off (the routes answer 404) */
  deviceLinks: DeviceLink[] | null
  adminAccounts: AdminAccount[]
  /** GET /api/account/connections; DELETE /api/account/connections/{id} takes one away */
  connections: Connection[]
  /** DELETE /api/account/connections/{id} answers 403 step_up_required until the step-up is done */
  connectionsStepUp: boolean
  /** the people core.MayRecover refuses besides yourself (the superadmin, an inactive person) */
  unrecoverable: string[]
  /** a step-up is fresh */
  stepUp: boolean
  /** the lifetime of a link made now (24 h; negative: made already expired) */
  linkTtlMs: number
  /** POST /api/me/sessions/revoke answers the native client's rotation body instead of 204 (a web page ignores it) */
  rotationBody: boolean
  /** POST /api/auth/token */
  tokens: Record<string, TokenInfo>
  /** GET /api/me answers 401 no_session until a passkey sign-in (POST /api/auth/login/finish) or a registration */
  signedOut: boolean
  /** POST /api/me/app-connect: the challenges of the grants made, the code answered, and a refusal to answer instead */
  appConnect: { challenges: string[]; code: string; refuse?: { status: number; code: string } }
  seq: number
}

const HUB = 'https://hub.example.org'

export function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } })
}

const noContent = () => new Response(null, { status: 204 })
const error = (status: number, code: string, message = code) => json(status, { error: code, message })

/** A made-up 43-character link token (never a real one). */
export const token = (n: number) => `tok${String(n).padStart(4, '0')}`.padEnd(43, 'x')

const iso = (ms: number) => new Date(ms).toISOString()

export const ALICE: Me = {
  person: { id: 'per_alice22222222222', name: 'Alice', role: 'owner', superadmin: true },
  account: { id: 'acc_family2222222222', name: 'The Example Family' },
}

export function defaultState(): HubState {
  const now = Date.now()
  return {
    me: structuredClone(ALICE),
    account: {
      id: ALICE.account.id,
      name: ALICE.account.name,
      members: [{ id: ALICE.person.id, name: 'Alice', role: 'owner', joined_at: '2026-11-01T10:00:00.000Z', you: true }],
      invites: null,
    },
    passkeys: [{ id: 'pk_mac22222222222222', name: 'Mac', created_at: '2026-11-01T10:00:00.000Z', last_used_at: iso(now - 60_000) }],
    sessions: [
      {
        id: 'ses_laptop2222222222',
        kind: 'browser',
        label: 'Chrome on Mac',
        client: 'Chrome',
        platform: 'Mac',
        created_at: '2026-12-07T08:10:00.000Z',
        last_seen_at: iso(now),
        expires_at: iso(now + 6 * 86_400_000),
        current: true,
      },
    ],
    deviceLinks: [],
    adminAccounts: [],
    connections: [],
    connectionsStepUp: false,
    unrecoverable: [],
    stepUp: false,
    linkTtlMs: 24 * 3_600_000,
    rotationBody: false,
    tokens: {},
    signedOut: false,
    appConnect: { challenges: [], code: token(77) },
    seq: 0,
  }
}

/** mockHub stubs fetch with the hub. The state may be changed between steps of a test. */
export function mockHub(patch: Partial<HubState> = {}) {
  const state: HubState = { ...defaultState(), ...patch }
  const calls: Call[] = []
  const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
    const method = init?.method ?? 'GET'
    const url = String(input)
    const body = init?.body ? (JSON.parse(String(init.body)) as unknown) : undefined
    calls.push({ method, url, body })
    return handle(state, method, url, body as Record<string, unknown> | undefined)
  })
  vi.stubGlobal('fetch', fetchMock)
  return {
    state,
    calls,
    /** the calls that change something, without the step-up ceremony */
    writes: () => calls.filter((c) => c.method !== 'GET' && !c.url.startsWith('/api/auth/stepup')).map((c) => `${c.method} ${c.url}`),
  }
}

function needStepUp(s: HubState) {
  return s.stepUp ? undefined : error(403, 'step_up_required', 'step-up required')
}

function newLink(s: HubState, prefix: string): { id: string; url: string; created_at: string; expires_at: string } {
  s.seq++
  const now = Date.now()
  return {
    id: `inv_${prefix}${String(s.seq).padStart(16 - prefix.length, '2')}`,
    url: `${HUB}/join#t=${token(s.seq)}`,
    created_at: iso(now),
    expires_at: iso(now + s.linkTtlMs),
  }
}

/** recoveryOf issues a recovery link for p (replacing an older one) the way IssueRecovery does. */
function recoveryOf(s: HubState, p: { id: string; name: string }): [CreatedRecovery, RecoveryLink] {
  const l = newLink(s, 'recover')
  return [
    { id: l.id, url: l.url, expires_at: l.expires_at, person: { id: p.id, name: p.name } },
    { id: l.id, created_at: l.created_at, expires_at: l.expires_at, created_by: { id: s.me.person.id, name: s.me.person.name } },
  ]
}

function handle(s: HubState, method: string, url: string, body: Record<string, unknown> | undefined): Response {
  const path = url.split('?')[0]
  const route = `${method} ${path}`
  let m: RegExpExecArray | null

  // ---------------------------------------------------------------- auth
  if (route === 'GET /api/me') return s.signedOut ? error(401, 'no_session') : json(200, s.me)
  if (route === 'POST /api/auth/login/begin') return json(200, { options: { challenge: 'Y2hhbGxlbmdl', rpId: 'hub.example.org' } })
  if (route === 'POST /api/auth/login/finish') {
    // A sign-in counts as a fresh step-up.
    s.signedOut = false
    s.stepUp = true
    return json(200, s.me)
  }
  if (route === 'POST /api/auth/stepup/begin') return json(200, { options: { challenge: 'Y2hhbGxlbmdl', rpId: 'hub.example.org' } })
  if (route === 'POST /api/auth/stepup/finish') {
    s.stepUp = true
    return json(200, { step_up_until: iso(Date.now() + 300_000) })
  }
  if (route === 'POST /api/auth/logout') {
    s.signedOut = true
    return noContent()
  }
  if (route === 'POST /api/auth/token') {
    const info = s.tokens[String(body?.token)]
    return info ? json(200, info) : error(404, 'not_found', 'link not found')
  }
  if (route === 'POST /api/auth/register/begin') {
    return s.tokens[String(body?.token)] ? json(200, { options: { challenge: 'Y2hhbGxlbmdl', rp: { id: 'hub.example.org' } } }) : error(404, 'not_found')
  }
  if (route === 'POST /api/auth/register/finish') {
    // A registration signs the person in and counts as a fresh step-up.
    s.signedOut = false
    s.stepUp = true
    return json(200, { person: { id: 'per_bella33333333333', name: 'Bella', role: 'member', superadmin: false }, account: s.me.account })
  }

  // ---------------------------------------------------------------- me
  if (route === 'GET /api/me/passkeys') return json(200, s.passkeys)
  if (route === 'DELETE /api/me') {
    // people.Options.SelfDelete: absent (404) without `self_delete` on the account; the refusals come before step-up.
    const state = s.account.self_delete
    if (!state) return error(404, 'not_found')
    if (state !== 'allowed') return error(409, state)
    const refused = needStepUp(s)
    if (refused) return refused
    if (body?.confirm !== s.me.person.name) return error(400, 'invalid', 'confirm must equal your name')
    s.signedOut = true
    return noContent()
  }
  if (route === 'POST /api/me/app-connect') {
    if (s.signedOut) return error(401, 'no_session')
    const refused = needStepUp(s)
    if (refused) return refused
    if (s.appConnect.refuse) return error(s.appConnect.refuse.status, s.appConnect.refuse.code)
    if (!/^[A-Za-z0-9_-]{43}$/.test(String(body?.challenge))) return error(400, 'invalid')
    s.appConnect.challenges.push(String(body?.challenge))
    return json(201, { code: s.appConnect.code, expires_at: iso(Date.now() + 300_000) })
  }
  if (route === 'DELETE /api/me/recovery-notice') {
    delete s.me.recovery_notice
    return noContent()
  }
  if (route === 'GET /api/me/sessions') return s.sessions ? json(200, s.sessions) : error(404, 'not_found')
  if (route === 'POST /api/me/sessions/revoke') {
    if (!s.sessions) return error(404, 'not_found')
    const refused = needStepUp(s)
    if (refused) return refused
    // Every session ends; the caller continues in a new one, with a new id (a rotation).
    const current = s.sessions.find((x) => x.current)
    if (!current) return error(401, 'no_session')
    const next = { ...current, id: 'ses_rotated222222222' }
    s.sessions = [next]
    if (s.rotationBody) {
      return json(200, { session: { id: next.id, token: token(999), kind: 'app', expires_at: next.expires_at, idle_timeout_seconds: 43200 } })
    }
    return noContent()
  }
  if ((m = /^DELETE \/api\/me\/sessions\/([^/]+)$/.exec(route))) {
    const id = decodeURIComponent(m[1])
    const hit = s.sessions?.find((x) => x.id === id)
    if (!s.sessions || !hit) return error(404, 'not_found')
    if (!hit.current) {
      const refused = needStepUp(s)
      if (refused) return refused
    }
    s.sessions = s.sessions.filter((x) => x.id !== id)
    return noContent()
  }
  if (route === 'GET /api/me/device-links') return s.deviceLinks ? json(200, s.deviceLinks) : error(404, 'not_found')
  if (route === 'POST /api/me/device-links') {
    if (!s.deviceLinks) return error(404, 'not_found')
    const refused = needStepUp(s)
    if (refused) return refused
    const live = s.deviceLinks.filter((l) => Date.parse(l.expires_at) > Date.now())
    if (live.length >= 5) return error(409, 'conflict', 'withdraw a pending device link first')
    const l = newLink(s, 'device')
    s.deviceLinks = [...s.deviceLinks, { id: l.id, created_at: l.created_at, expires_at: l.expires_at }]
    const created: CreatedDeviceLink = { id: l.id, url: l.url, expires_at: l.expires_at }
    return json(201, created)
  }
  if ((m = /^DELETE \/api\/me\/device-links\/([^/]+)$/.exec(route))) {
    const id = decodeURIComponent(m[1])
    if (!s.deviceLinks?.some((l) => l.id === id)) return error(404, 'not_found')
    s.deviceLinks = s.deviceLinks.filter((l) => l.id !== id)
    return noContent()
  }

  // ---------------------------------------------------------------- account
  if (route === 'GET /api/account') return json(200, s.account)
  if (route === 'GET /api/account/connections') return json(200, s.connections)
  if ((m = /^DELETE \/api\/account\/connections\/([^/]+)$/.exec(route))) {
    const id = decodeURIComponent(m[1])
    if (!s.connections.some((c) => c.grant_id === id)) return error(404, 'not_found')
    if (s.connectionsStepUp) {
      const refused = needStepUp(s)
      if (refused) return refused
    }
    s.connections = s.connections.filter((c) => c.grant_id !== id)
    return noContent()
  }
  if ((m = /^(POST|DELETE) \/api\/account\/members\/([^/]+)\/recovery$/.exec(route))) {
    const id = decodeURIComponent(m[2])
    const p = (s.account.members ?? []).find((x) => x.id === id)
    if (!p || p.recovery === undefined) return error(404, 'not_found')
    if (m[1] === 'DELETE') {
      if (!p.recovery) return error(404, 'not_found')
      setMember(s, id, { recovery: null })
      return noContent()
    }
    const refused = needStepUp(s)
    if (refused) return refused
    if (p.you || s.me.person.role !== 'owner' || s.unrecoverable.includes(id)) return error(403, 'recovery_refused', 'recovery refused')
    const [created, live] = recoveryOf(s, p)
    setMember(s, id, { recovery: live })
    return json(201, created)
  }

  // ---------------------------------------------------------------- superadmin
  if (route === 'GET /api/admin/accounts') return json(200, s.adminAccounts)
  if ((m = /^(POST|DELETE) \/api\/admin\/owners\/([^/]+)\/recovery$/.exec(route))) {
    const id = decodeURIComponent(m[2])
    const acc = s.adminAccounts.find((a) => a.owners?.some((o) => o.id === id))
    const o = acc?.owners?.find((x) => x.id === id)
    if (!acc || !o) return error(404, 'not_found')
    if (m[1] === 'DELETE') {
      if (!o.recovery) return error(404, 'not_found')
      o.recovery = null
      return noContent()
    }
    const refused = needStepUp(s)
    if (refused) return refused
    const [created, live] = recoveryOf(s, o)
    o.recovery = live
    return json(201, created)
  }

  return error(404, 'not_found')
}

function setMember(s: HubState, id: string, patch: Partial<Member>) {
  s.account = { ...s.account, members: (s.account.members ?? []).map((x) => (x.id === id ? { ...x, ...patch } : x)) }
}
