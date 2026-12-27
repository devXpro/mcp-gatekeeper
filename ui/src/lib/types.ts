// Wire types of the gatekeeper's JSON API (auth, account, superadmin, the consent
// API). Times are RFC 3339 strings. Go encodes empty slices as null, so every list a Go struct sends may be null. An
// application extends these with its own fields (a multi-module hub: `modules` on GET /api/account).

/**
 * A UI language the package knows (i18n/languages.ts lists them with their names). An application offers a subset,
 * configure({ languages }); the default is ru and en.
 */
export type Lang = 'en' | 'ru' | 'uk' | 'de' | 'pl' | 'es' | 'fr' | 'it' | 'pt-BR' | 'nl' | 'tr' | 'ar' | 'zh-Hans' | 'zh-Hant'
export type Role = 'owner' | 'member'

// ---------------------------------------------------------------- auth

export interface MePerson {
  id: string
  name: string
  role: Role
  superadmin: boolean
}

export interface AccountRef {
  id: string
  name: string
}

/** Who restored the person's access, and when (docs/NATIVE.md, The notice). */
export interface RecoveryNotice {
  at: string
  by: { id: string; name: string }
}

/** A recovery link made for the signed-in person that still waits (docs/NATIVE.md, The notice); read only. */
export interface PendingRecovery {
  created_by: { id: string; name: string }
  expires_at: string
}

/** GET /api/me */
export interface Me {
  person: MePerson
  account: AccountRef
  step_up_until?: string | null
  /** present once after a recovery link of the person was redeemed, until DELETE /api/me/recovery-notice */
  recovery_notice?: RecoveryNotice | null
  /** present while a recovery link made for this person waits to be opened, absent otherwise */
  pending_recovery?: PendingRecovery | null
}

/** The kind of a one-time link; `device` and `recovery` come with docs/NATIVE.md (v0.5.0). */
export type InviteKind = 'setup' | 'owner' | 'member' | 'device' | 'recovery'

/** POST /api/auth/token */
export interface TokenInfo {
  kind: InviteKind
  name: string
  account_name?: string
  /** an owner invite into an account that has an owner already: the person joins it as a co-owner */
  co_owner?: boolean
  /** a recovery link: the current name of whoever made it */
  issued_by?: string
}

/** The answer of every passkey "begin" call: WebAuthn options for the browser. */
export interface Begin {
  options: unknown
}

/** GET /api/me/passkeys */
export interface Passkey {
  id: string
  name: string
  created_at: string
  last_used_at?: string | null
  /** the application's app this passkey belongs to (auth.Options.Apps, by AAGUID); absent without Apps */
  app?: string | null
}

/** GET /api/me/sessions: one of the person's live sessions (docs/NATIVE.md, Sessions). */
export interface Session {
  id: string
  kind: 'browser' | 'app'
  /** English, for logs: the screens build their own text from client, platform and kind */
  label: string
  /** a browser ("Chrome") or the application's app name; null when unknown */
  client: string | null
  /** "iPhone", "Mac", …; null when unknown */
  platform: string | null
  created_at: string
  last_seen_at: string
  expires_at: string
  current: boolean
}

/** GET /api/me/device-links: a pending device link (its URL is answered only once, by the POST). */
export interface DeviceLink {
  id: string
  created_at: string
  expires_at: string
}

/** POST /api/me/device-links */
export interface CreatedDeviceLink {
  id: string
  url: string
  expires_at: string
}

/** A live recovery link, as member rows and the admin's owner rows show it (never its URL). */
export interface RecoveryLink {
  id: string
  created_at: string
  expires_at: string
  created_by: { id: string; name: string }
}

/** POST /api/account/members/{id}/recovery and POST /api/admin/owners/{id}/recovery */
export interface CreatedRecovery {
  id: string
  url: string
  expires_at: string
  person: { id: string; name: string }
}

// ---------------------------------------------------------------- account

/**
 * A person of the account. `access_until`, `permissions` and `active` come only from an application with a permission
 * catalog (people.Options.Permissions): the end of the person's access (null: none), the application's permission
 * ids ("all": everything) and whether the person may still sign in.
 */
export interface Member {
  id: string
  name: string
  role: Role
  joined_at: string
  you: boolean
  access_until?: string | null
  permissions?: string[] | null
  active?: boolean
  /**
   * The person's live recovery link, to an owner, only from an application with recovery links
   * (people.Options.Recovery): null without one. Absent: the application has no recovery.
   */
  recovery?: RecoveryLink | null
}

export interface InviteRow {
  id: string
  name: string
  expires_at: string
  /** "owner" for a co-owner's invite (people.Options.CoOwners) */
  role?: Role
  access_until?: string | null
  permissions?: string[] | null
}

/**
 * One permission of the application's catalog (core.PermissionInfo): the invite sheet and the member detail show it
 * as a tick, under its group. A title or group may be a label map ({"ru": …, "en": …}).
 */
export interface PermissionInfo {
  id: string
  title: string | Record<string, string>
  group?: string | Record<string, string>
}

/** POST /api/account/invites; the access fields only with a catalog, `role` only with co-owners. */
export interface InviteBody {
  name: string
  access_until?: string
  permissions?: string[]
  role?: Role
}

/** PATCH /api/account/members/{id}: a field left out stays; access_until null removes the end. */
export interface MemberPatch {
  access_until?: string | null
  permissions?: string[]
}

/** GET /api/account; an application adds its own fields (a multi-module hub: `modules`). */
/**
 * `self_delete` of GET /api/account (people.Options.SelfDelete): whether the viewer may delete their own account now
 * (`DELETE /api/me`), or the code that route refuses it with. Absent while the option is off.
 */
export type SelfDelete = 'allowed' | 'last_owner' | 'superadmin'

export interface Account {
  id: string
  name: string
  members: Member[] | null
  invites: InviteRow[] | null
  self_delete?: SelfDelete
}

/** POST /api/account/invites */
export interface CreatedInvite {
  id: string
  url: string
  expires_at: string
}

/**
 * GET /api/account/connections; `resource` is the resource id (an object with an id is accepted too). Besides the
 * OAuth grants an application may list standing keys, e.g. legacy keys of ChatGPT Sites:
 * `assistant: "site"`, a `label`, and an id `lk_…` (in `grant_id`; a bare `id` is
 * accepted too) that `DELETE /api/account/connections/{id}` takes.
 */
export interface Connection {
  grant_id: string
  id?: string
  resource: string | { id: string; name?: string }
  assistant: string
  client_name: string
  label?: string
  person: { id: string; name: string }
  created_at?: string | null
  last_used_at?: string | null
}

/** One audit line as the account and admin audit APIs send it. */
export interface AuditEntry {
  id: string
  at: string
  action: string
  actor?: string | { id: string; name?: string } | null
  actor_name?: string
  target?: string
  detail?: Record<string, string> | null
  ip?: string
}

// ---------------------------------------------------------------- consent (§5.5)

export interface ConsentTool {
  name: string
  title: string
  access: 'read' | 'write'
  /**
   * the section the tool is listed under (a resource that holds several services: the service's name), as the server
   * sent it; absent: the resource has no sections
   */
  group?: string
}

/** The resource (a multi-module hub: a module) an assistant asks for. */
export interface ConsentResource {
  id: string
  name: string
  description: string
  tools: ConsentTool[] | null
}

/**
 * GET /api/oauth/txn/{txn}. `started_from` and `client_kind` come with the consent-phishing fix:
 * where the authorize request came from (the assistant's own page, `elsewhere` for a link opened by hand or from
 * another site) and whether the client registered itself (`dcr`, its name is self-declared) or is published by the
 * assistant (`cimd`).
 */
export interface ConsentTxn {
  assistant: string
  client_name: string
  redirect_host: string
  resource: ConsentResource
  account: AccountRef
  already_granted: boolean
  started_from?: 'assistant' | 'elsewhere' | 'unknown' | 'app'
  client_kind?: 'dcr' | 'cimd'
  /**
   * a native app of the application (`assistant` is `app:<id>`): it returns to a loopback callback on this computer
   * or, with `scheme`, to its private-use URI scheme callback `<scheme>:/oauth/callback` on this device (RFC 8252)
   */
  app?: { id: string; name: string; scheme?: string }
}

/** approve and deny */
export interface Redirect {
  redirect_url: string
}

// ---------------------------------------------------------------- superadmin

export interface AdminAccount {
  id: string
  name: string
  /** a count, or the list itself */
  members: number | unknown[] | null
  /** an application's resources on in the account (a multi-module hub: modules): a count, or the list itself */
  modules?: number | unknown[] | null
  created_at: string
  /** the account's owners who are not the superadmin, oldest first; only with recovery links (people.Options.Recovery) */
  owners?: AdminOwner[] | null
}

/** An owner on the superadmin's accounts page, with their live recovery link (null without one). */
export interface AdminOwner {
  id: string
  name: string
  recovery: RecoveryLink | null
}

/** POST /api/admin/accounts */
export interface AdminAccountCreated {
  account: AccountRef
  invite: { url: string; expires_at: string }
}
