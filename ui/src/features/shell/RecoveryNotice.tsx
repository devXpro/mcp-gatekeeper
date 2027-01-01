import { useQueryClient } from '@tanstack/react-query'
import { KeyRound, Unplug } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useApp } from '../../app/context'
import { AssistantTile } from '../../components/assistant'
import { Button } from '../../components/ui/button'
import { ActionSheet, Sheet } from '../../components/ui/sheet'
import { useStepUp } from '../auth/stepup'
import { useLang } from '../../i18n'
import { api, isApiError, seg } from '../../lib/api'
import { assistantName } from '../../lib/assistant'
import { connectionResourceName } from '../../lib/connections'
import { errorText } from '../../lib/errors'
import { fmtDate, fmtDateTime } from '../../lib/format'
import { useSticky } from '../../lib/hooks'
import { qk, useAccount, useConnections } from '../../lib/queries'
import { toast } from '../../lib/toast'
import type { Connection, Me, RecoveryNotice as Notice } from '../../lib/types'
import { shownName } from '../../lib/names'
import { useRefresh } from './Screen'

// «Доступ восстановлен» (docs/NATIVE.md, The notice): after someone restored the person's access, GET /api/me carries
// `recovery_notice` until it is acknowledged (DELETE /api/me/recovery-notice). The shell shows it once, over whatever
// page is open, on whichever device signs in first. A recovery keeps the person's AI connections, including any made by
// whoever held the access before, so the notice lists them with «Отключить все» (each one through the same route as
// the connections page; a step-up when the hub asks for one).

/** connId is the id a connection is revoked by: a grant's id, or an application's own (e.g. a legacy key). */
const connId = (c: Connection) => c.grant_id || c.id || ''

export function RecoveryNotice({ me }: { me: Me }) {
  const { t } = useTranslation()
  const lang = useLang()
  const qc = useQueryClient()
  // Acknowledged here: hidden at once, whatever the DELETE answers (the server shows it again next time if it failed).
  const [seen, setSeen] = useState<string>()
  const notice = me.recovery_notice && me.recovery_notice.at !== seen ? me.recovery_notice : undefined
  const shown = useSticky<Notice>(notice)

  const acknowledge = () => {
    if (!notice) return
    setSeen(notice.at)
    qc.setQueryData<Me>(qk.me, (m) => m && { ...m, recovery_notice: undefined })
    void api.del('/me/recovery-notice').catch(() => undefined)
  }

  return (
    <Sheet open={!!notice} onClose={acknowledge} title={t('recovery.notice.title')} hiddenTitle size="alert" titleVariant="small">
      {shown && (
        <div className="flex flex-col items-center px-2 pt-2 text-center">
          <KeyRound aria-hidden className="size-12 text-warning" />
          <p aria-hidden className="mt-3 type-title-3">
            {t('recovery.notice.title')}
          </p>
          <p className="mt-1.5 type-subheadline text-label-2">{t('recovery.notice.text', { name: shownName(shown.by.name, t), when: fmtDateTime(shown.at, lang) })}</p>
          <NoticeConnections personId={me.person.id} />
          <Button className="mt-6" variant="filled" size="lg" onClick={acknowledge} autoFocus>
            {t('recovery.notice.ok')}
          </Button>
        </div>
      )}
    </Sheet>
  )
}

/** NoticeConnections lists the person's own AI connections with «Отключить все»; nothing when there are none. */
function NoticeConnections({ personId }: { personId: string }) {
  const { t } = useTranslation()
  const refresh = useRefresh()
  const lang = useLang()
  const app = useApp()
  const { withStepUp } = useStepUp()
  const account = useAccount()
  const connections = useConnections()
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const mine = (connections.data ?? []).filter((c) => c.person.id === personId)
  if (connections.error && !connections.data) return <p className="mt-5 type-footnote text-label-2">{t('connect.connections.failed')}</p>
  if (mine.length === 0) return null
  const resources = account.data ? app.resources(account.data) : []
  const resourceName = (c: Connection) => connectionResourceName(c, resources, app.connect)

  const disconnectAll = async () => {
    setConfirm(false)
    setBusy(true)
    try {
      // One by one, every one tried even if another is refused; a step-up asked by the first is answered once for the
      // rest, and the list is read again either way.
      const done = await withStepUp(async () => {
        let failure: unknown
        for (const c of mine) {
          try {
            await api.del(`/account/connections/${seg(connId(c))}`)
          } catch (err) {
            if (isApiError(err, 'step_up_required')) throw err
            if (!isApiError(err, 'not_found')) failure ??= err
          }
        }
        if (failure) throw failure
        return true
      }, t('stepup.action.disconnect_all'))
      await refresh(qk.connections)
      if (done) toast(t('recovery.notice.disconnected'))
    } catch (err) {
      toast(errorText(err, t), 'warning')
      void refresh(qk.connections)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section aria-label={t('recovery.notice.connections')} className="mt-5 w-full text-start">
      <p className="type-footnote text-label-2">{t('recovery.notice.connections')}</p>
      <ul className="mt-2 flex flex-col gap-2.5 rounded-lg bg-fill p-3">
        {mine.map((c) => (
          <li key={connId(c)} className="flex items-center gap-3">
            <AssistantTile assistant={c.assistant} size="sm" />
            <div className="min-w-0 flex-1">
              <p className="truncate type-subheadline">{assistantName(c.assistant, c.client_name)}</p>
              <p className="truncate type-footnote text-label-2">
                {[resourceName(c) || undefined, c.created_at ? t('connect.connected_on', { date: fmtDate(c.created_at, lang) }) : undefined].filter(Boolean).join(' · ')}
              </p>
            </div>
          </li>
        ))}
      </ul>
      <p className="mt-2 type-footnote text-label-2">{t('recovery.notice.connections.text')}</p>
      <Button className="mt-3 w-full" variant="tinted" size="md" loading={busy} icon={<Unplug aria-hidden className="size-5" />} onClick={() => setConfirm(true)}>
        {t('recovery.notice.disconnect_all')}
      </Button>
      <ActionSheet
        open={confirm}
        title={t('recovery.notice.disconnect_all.confirm')}
        text={t('recovery.notice.disconnect_all.text')}
        action={t('recovery.notice.disconnect_all')}
        onConfirm={() => void disconnectAll()}
        onCancel={() => setConfirm(false)}
      />
    </section>
  )
}
