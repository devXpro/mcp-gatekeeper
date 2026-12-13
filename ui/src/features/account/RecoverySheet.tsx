import { useQueryClient } from '@tanstack/react-query'
import { CircleCheck, Clock, Hand, History, KeyRound, type LucideIcon } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { TimedLink } from '../../components/invite'
import { Button } from '../../components/ui/button'
import { Sheet, SheetFooter } from '../../components/ui/sheet'
import { useStepUp } from '../auth/stepup'
import { useLang } from '../../i18n'
import { api, isApiError, seg } from '../../lib/api'
import { cn } from '../../lib/cn'
import { errorText } from '../../lib/errors'
import { fmtRelative } from '../../lib/format'
import { useSticky } from '../../lib/hooks'
import { fade } from '../../lib/motion'
import { qk } from '../../lib/queries'
import { toast } from '../../lib/toast'
import type { CreatedRecovery, RecoveryLink } from '../../lib/types'
import { shownName } from '../../lib/names'

// «Восстановить доступ» (docs/NATIVE.md, Recovery links): an owner for a person of their account (a member, or a
// co-owner), the superadmin for an owner of any account. The sheet spells out what happens first, then makes the link
// (step-up) and shows it once: QR, link, share, the time left, «Отозвать». Whoever opens it becomes that person: their
// old passkeys and sessions go; the account, role, term, permissions and AI connections stay.

/** Who a recovery link is for, and through which route: the account's (an owner) or the admin's (the superadmin). */
export interface RecoveryTarget {
  person: { id: string; name: string }
  scope: 'account' | 'admin'
  /** the person's live link, if any: a new one replaces it */
  live?: RecoveryLink | null
}

const path = (scope: RecoveryTarget['scope'], id: string) =>
  scope === 'account' ? `/account/members/${seg(id)}/recovery` : `/admin/owners/${seg(id)}/recovery`

const listKey = (scope: RecoveryTarget['scope']) => (scope === 'account' ? qk.account : qk.adminAccounts)

export function RecoverySheet({ target, onClose }: { target: RecoveryTarget | undefined; onClose: () => void }) {
  const { t } = useTranslation()
  const shown = useSticky(target)
  return (
    <Sheet open={!!target} onClose={onClose} title={t('recovery.title')}>
      {shown && <RecoveryFlow key={`${shown.scope}:${shown.person.id}`} target={shown} onClose={onClose} />}
    </Sheet>
  )
}

function RecoveryFlow({ target, onClose }: { target: RecoveryTarget; onClose: () => void }) {
  const { t } = useTranslation()
  const lang = useLang()
  const qc = useQueryClient()
  const { withStepUp } = useStepUp()
  const [created, setCreated] = useState<CreatedRecovery>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const name = shownName(target.person.name, t)

  const create = async () => {
    setBusy(true)
    setError(undefined)
    try {
      const res = await withStepUp(() => api.post<CreatedRecovery>(path(target.scope, target.person.id), {}), t('stepup.action.recovery', { name }))
      if (res) setCreated(res)
    } catch (err) {
      // 403 recovery_refused: the chain does not allow it (error.recovery_refused says why); never retried.
      setError(errorText(err, t))
    } finally {
      setBusy(false)
      void qc.invalidateQueries({ queryKey: listKey(target.scope) })
    }
  }

  const revoke = async () => {
    setBusy(true)
    try {
      await revokeRecovery(target.scope, target.person.id)
      toast(t('recovery.revoked'))
      onClose()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
      void qc.invalidateQueries({ queryKey: listKey(target.scope) })
    }
  }

  return (
    <AnimatePresence mode="wait" initial={false}>
      {created ? (
        <motion.div key="link" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={fade.fast}>
          <p className="mb-5 px-1 text-center type-subheadline text-label-2">{t('recovery.ready', { name })}</p>
          <TimedLink
            url={created.url}
            expiresAt={created.expires_at}
            shareText={t('recovery.share_text', { name })}
            footnote={t('recovery.footnote', { name })}
            qrLabel={t('recovery.qr')}
            linkLabel={t('recovery.link')}
          />
          {error && (
            <p role="alert" className="mt-4 px-1 type-footnote text-danger-text">
              {error}
            </p>
          )}
          <SheetFooter>
            <div className="flex flex-col gap-2">
              <Button variant="destructive" size="lg" loading={busy} onClick={() => void revoke()}>
                {t('recovery.revoke')}
              </Button>
              <Button variant="filled" size="lg" onClick={onClose}>
                {t('common.done')}
              </Button>
            </div>
          </SheetFooter>
        </motion.div>
      ) : (
        <motion.div key="explain" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={fade.fast}>
          <p className="px-1 type-callout">{t('recovery.text', { name })}</p>
          <RecoveryConsequences name={name} side="issuer" className="mt-4" />
          {target.live && (
            <p className="mt-4 px-1 type-footnote text-label-2">
              {t('recovery.live', { time: fmtRelative(target.live.expires_at, lang), by: shownName(target.live.created_by.name, t) })}
            </p>
          )}
          {error && (
            <p role="alert" className="mt-4 px-1 type-footnote text-danger-text">
              {error}
            </p>
          )}
          <SheetFooter>
            <div className="flex flex-col gap-2">
              <Button variant="filled" size="lg" loading={busy} onClick={() => void create()}>
                {t(target.live ? 'recovery.replace' : 'recovery.create')}
              </Button>
              {target.live && (
                <Button variant="destructive" size="lg" disabled={busy} onClick={() => void revoke()}>
                  {t('recovery.revoke')}
                </Button>
              )}
            </div>
          </SheetFooter>
        </motion.div>
      )}
    </AnimatePresence>
  )
}

/** revokeRecovery withdraws the person's live recovery link; 404 (used, expired or gone) counts as done. */
async function revokeRecovery(scope: RecoveryTarget['scope'], id: string) {
  try {
    await api.del(path(scope, id))
  } catch (err) {
    if (!isApiError(err, 'not_found')) throw err
  }
}

/** RevokeRecoveryButton is the «Отозвать» capsule of a row that shows a live recovery link. */
export function RevokeRecoveryButton({ scope, person }: { scope: RecoveryTarget['scope']; person: { id: string; name: string } }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [busy, setBusy] = useState(false)
  const revoke = async () => {
    setBusy(true)
    try {
      await revokeRecovery(scope, person.id)
      toast(t('recovery.revoked'))
    } catch (err) {
      toast(errorText(err, t), 'warning')
    } finally {
      setBusy(false)
      void qc.invalidateQueries({ queryKey: listKey(scope) })
    }
  }
  return (
    <button
      type="button"
      onClick={() => void revoke()}
      disabled={busy}
      aria-label={t('recovery.revoke.label', { name: person.name })}
      className="inline-flex h-8 shrink-0 items-center rounded-full bg-fill px-3 text-[14px] font-semibold text-danger-text hover:brightness-110 disabled:opacity-40"
    >
      {t('account.invite.revoke')}
    </button>
  )
}

/**
 * RecoveryConsequences spells out what a recovery link does, before it is made (side "issuer") and before the passkey
 * prompt of the person who opens it (side "person").
 */
export function RecoveryConsequences({ name, side, className }: { name: string; side: 'issuer' | 'person'; className?: string }) {
  const { t } = useTranslation()
  const items: [LucideIcon, string, string][] = [
    [KeyRound, 'text-danger-text', t('recovery.consequence.wipe', { name })],
    [CircleCheck, 'text-success', t('recovery.consequence.keep')],
    [Clock, 'text-label-2', t('recovery.consequence.once')],
    [History, 'text-label-2', t('recovery.consequence.log', { name })],
    side === 'issuer' ? [Hand, 'text-warning', t('recovery.consequence.hand', { name })] : [Hand, 'text-warning', t('recovery.consequence.notyou', { name })],
  ]
  return (
    <ul className={cn('flex flex-col gap-3 rounded-lg bg-fill p-4 text-start', className)} aria-label={t('recovery.consequences')}>
      {items.map(([Icon, tone, text]) => (
        <li key={text} className="flex items-start gap-3 type-subheadline">
          <Icon aria-hidden className={cn('mt-0.5 size-5 shrink-0', tone)} />
          <span>{text}</span>
        </li>
      ))}
    </ul>
  )
}
