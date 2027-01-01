import { Link2, QrCode } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { TimedLink } from '../../components/invite'
import { Button } from '../../components/ui/button'
import { ErrorState } from '../../components/ui/feedback'
import { Row, Section } from '../../components/ui/list'
import { Sheet, SheetFooter } from '../../components/ui/sheet'
import { IconTile } from '../../components/ui/tile'
import { useStepUp } from '../auth/stepup'
import { useLang } from '../../i18n'
import { api, isApiError, seg } from '../../lib/api'
import { errorText } from '../../lib/errors'
import { fmtRelative } from '../../lib/format'
import { useNow, useSticky } from '../../lib/hooks'
import { qk, useMe } from '../../lib/queries'
import { toast } from '../../lib/toast'
import type { CreatedDeviceLink, DeviceLink } from '../../lib/types'
import { useRefresh } from '../shell/Screen'
import { loadQR } from '../../components/qr'

// «Подключить устройство» (docs/NATIVE.md, Device links): a one-time link, and its QR code, that adds a passkey of
// another device (a browser or the application's app) to the person who made it. Making one needs a step-up; at most
// five wait at a time. The pending ones are listed on the passkeys page, each with «Отозвать».

type Made = { link: CreatedDeviceLink } | { error: string; limit: boolean }

/**
 * DeviceLinkButton is «Подключить устройство»: it makes a device link (the passkey first), and the sheet opens with the
 * link, or with the reason there is none.
 */
export function DeviceLinkButton() {
  const { t } = useTranslation()
  const refresh = useRefresh()
  const { withStepUp } = useStepUp()
  const [busy, setBusy] = useState(false)
  const [made, setMade] = useState<Made>()
  const shown = useSticky(made)

  const make = async () => {
    setBusy(true)
    try {
      const link = await withStepUp(() => Promise.all([api.post<CreatedDeviceLink>('/me/device-links', {}), loadQR()]).then(([x]) => x), t('stepup.action.device_link'))
      if (!link) return
      await refresh(qk.deviceLinks)
      setMade({ link })
    } catch (err) {
      // 409 conflict: five device links are pending already; withdrawing one is the way out.
      const limit = isApiError(err, 'conflict')
      setMade({ error: limit ? t('device.link.limit') : errorText(err, t), limit })
    } finally {
      setBusy(false)
    }
  }
  const close = () => setMade(undefined)
  return (
    <>
      <Button className="mt-3 w-full" variant="tinted" size="md" loading={busy && !made} onClick={() => void make()} icon={<QrCode aria-hidden className="size-5" />}>
        {t('device.link.title')}
      </Button>
      <p className="mt-2 px-4 type-footnote text-label-2">{t('device.link.footer')}</p>
      <Sheet open={!!made} onClose={close} title={t('device.link.title')}>
        {shown && <DeviceLink key={'link' in shown ? shown.link.url : ''} made={shown} busy={busy} onAgain={make} onClose={close} />}
      </Sheet>
    </>
  )
}

function DeviceLink({ made, busy, onAgain, onClose }: { made: Made; busy: boolean; onAgain: () => Promise<void>; onClose: () => void }) {
  const { t } = useTranslation()
  const name = useMe().data?.person.name ?? ''
  const now = useNow(10_000)
  if ('error' in made) {
    return (
      <>
        <ErrorState compact text={made.error} onRetry={made.limit ? undefined : onAgain} />
        <SheetFooter>
          <Button variant="filled" size="lg" onClick={onClose}>
            {t('common.close')}
          </Button>
        </SheetFooter>
      </>
    )
  }
  const { link } = made
  const expired = !(Date.parse(link.expires_at) > now)
  return (
    <>
      <p className="mb-5 px-1 text-center type-subheadline text-label-2">{t('device.link.text')}</p>
      <TimedLink
        url={link.url}
        expiresAt={link.expires_at}
        shareText={t('device.link.share_text')}
        footnote={t('device.link.footnote', { name })}
        qrLabel={t('device.link.qr')}
        linkLabel={t('device.link.link')}
      />
      <SheetFooter>
        <div className="flex flex-col gap-2">
          {expired && (
            <Button variant="tinted" size="lg" loading={busy} onClick={() => void onAgain()}>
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
  const refresh = useRefresh()
  const [busy, setBusy] = useState<string>()

  const revoke = async (l: DeviceLink) => {
    setBusy(l.id)
    try {
      await api.del(`/me/device-links/${seg(l.id)}`)
      await refresh(qk.deviceLinks)
      toast(t('device.link.revoked'))
    } catch (err) {
      // 404: used or expired meanwhile; the list is read again either way.
      if (!isApiError(err, 'not_found')) toast(errorText(err, t), 'warning')
      void refresh(qk.deviceLinks)
    } finally {
      setBusy(undefined)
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
