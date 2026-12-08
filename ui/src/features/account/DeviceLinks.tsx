import { useQueryClient } from '@tanstack/react-query'
import { Link2 } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { TimedLink } from '../../components/invite'
import { Button } from '../../components/ui/button'
import { ErrorState } from '../../components/ui/feedback'
import { Row, Section } from '../../components/ui/list'
import { Sheet, SheetFooter } from '../../components/ui/sheet'
import { Spinner } from '../../components/ui/spinner'
import { IconTile } from '../../components/ui/tile'
import { useStepUp } from '../auth/stepup'
import { useLang } from '../../i18n'
import { api, isApiError, seg } from '../../lib/api'
import { errorText } from '../../lib/errors'
import { fmtRelative } from '../../lib/format'
import { useNow } from '../../lib/hooks'
import { qk, useMe } from '../../lib/queries'
import { toast } from '../../lib/toast'
import type { CreatedDeviceLink, DeviceLink } from '../../lib/types'

// «Подключить устройство» (docs/NATIVE.md, Device links): a one-time link, and its QR code, that adds a passkey of
// another device (a browser or the application's app) to the person who made it. Making one needs a step-up; at most
// five wait at a time. The pending ones are listed on the passkeys page, each with «Отозвать».

/** DeviceLinkSheet makes a device link as it opens (step-up first) and shows it; cancelling the step-up closes it. */
export function DeviceLinkSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  return (
    <Sheet open={open} onClose={onClose} title={t('device.link.title')}>
      <DeviceLinkFlow onClose={onClose} />
    </Sheet>
  )
}

type State = { phase: 'making' } | { phase: 'link'; link: CreatedDeviceLink } | { phase: 'error'; text: string; limit: boolean }

function DeviceLinkFlow({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const { withStepUp } = useStepUp()
  const name = useMe().data?.person.name ?? ''
  const [state, setState] = useState<State>({ phase: 'making' })
  const started = useRef(false)
  const now = useNow(10_000)

  const make = async () => {
    setState({ phase: 'making' })
    try {
      const link = await withStepUp(() => api.post<CreatedDeviceLink>('/me/device-links', {}), t('stepup.action.device_link'))
      if (!link) return onClose()
      setState({ phase: 'link', link })
    } catch (err) {
      // 409 conflict: five device links are pending already; withdrawing one is the way out.
      const limit = isApiError(err, 'conflict')
      setState({ phase: 'error', text: limit ? t('device.link.limit') : errorText(err, t), limit })
    } finally {
      void qc.invalidateQueries({ queryKey: qk.deviceLinks })
    }
  }

  useEffect(() => {
    // Once per opening (StrictMode runs effects twice in development).
    if (started.current) return
    started.current = true
    void make()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  if (state.phase === 'making') {
    return (
      <div className="flex min-h-[200px] items-center justify-center" role="status" aria-label={t('device.link.making')}>
        <Spinner size="lg" />
      </div>
    )
  }
  if (state.phase === 'error') {
    return (
      <>
        <ErrorState compact text={state.text} onRetry={state.limit ? undefined : () => void make()} />
        <SheetFooter>
          <Button variant="filled" size="lg" onClick={onClose}>
            {t('common.close')}
          </Button>
        </SheetFooter>
      </>
    )
  }
  const expired = !(Date.parse(state.link.expires_at) > now)
  return (
    <>
      <p className="mb-5 px-1 text-center type-subheadline text-label-2">{t('device.link.text')}</p>
      <TimedLink
        url={state.link.url}
        expiresAt={state.link.expires_at}
        shareText={t('device.link.share_text')}
        footnote={t('device.link.footnote', { name })}
        appLink="device"
        qrLabel={t('device.link.qr')}
        linkLabel={t('device.link.link')}
      />
      <SheetFooter>
        <div className="flex flex-col gap-2">
          {expired && (
            <Button variant="tinted" size="lg" onClick={() => void make()}>
              {t('device.link.new')}
            </Button>
          )}
          <Button variant="filled" size="lg" onClick={onClose}>
            {t('common.done')}
          </Button>
        </div>
      </SheetFooter>
    </>
  )
}

/** PendingDeviceLinks lists the person's device links that wait to be opened, each with «Отозвать». */
export function PendingDeviceLinks({ links }: { links: DeviceLink[] }) {
  const { t } = useTranslation()
  const lang = useLang()
  const now = useNow()
  const qc = useQueryClient()
  const [busy, setBusy] = useState<string>()

  const revoke = async (l: DeviceLink) => {
    setBusy(l.id)
    try {
      await api.del(`/me/device-links/${seg(l.id)}`)
      toast(t('device.link.revoked'))
    } catch (err) {
      // 404: used or expired meanwhile; the list is read again either way.
      if (!isApiError(err, 'not_found')) toast(errorText(err, t), 'warning')
    } finally {
      setBusy(undefined)
      qc.setQueryData<DeviceLink[]>(qk.deviceLinks, (x) => x?.filter((y) => y.id !== l.id))
      void qc.invalidateQueries({ queryKey: qk.deviceLinks })
    }
  }

  const live = links.filter((l) => Date.parse(l.expires_at) > now)
  if (live.length === 0) return null
  return (
    <Section header={t('device.link.pending')} id="device-links" footer={t('device.link.pending.footer')}>
      {live.map((l) => (
        <Row
          key={l.id}
          iconInset
          leading={<IconTile icon={Link2} color="gray" />}
          title={t('device.link.row')}
          subtitle={t('device.link.until', { time: fmtRelative(l.expires_at, lang, now) })}
          trailing={
            <button
              type="button"
              onClick={() => void revoke(l)}
              disabled={busy === l.id}
              aria-label={t('device.link.revoke.label', { time: fmtRelative(l.expires_at, lang, now) })}
              className="inline-flex h-8 items-center rounded-full bg-fill px-3 text-[14px] font-semibold text-danger-text hover:brightness-110 disabled:opacity-40"
            >
              {t('account.invite.revoke')}
            </button>
          }
        />
      ))}
    </Section>
  )
}
