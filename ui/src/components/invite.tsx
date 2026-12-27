import { Share, Smartphone } from 'lucide-react'
import { lazy, Suspense, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useApp } from '../app/context'
import { useLang } from '../i18n'
import { appLinkUrl, openAppLink } from '../lib/applinks'
import { cn } from '../lib/cn'
import { fmtDateTime, fmtDuration } from '../lib/format'
import { useNow } from '../lib/hooks'
import { deviceClass } from '../lib/platform'
import { Button, ButtonAnchor } from './ui/button'
import { CopyField } from './ui/copy'
import { Skeleton } from './ui/feedback'

// An invite link, shown once after it is made: a QR code to scan with the other phone, the link
// to copy, and the system share sheet where there is one. The QR library loads only here.

const QRCodeView = lazy(() => import('./qrcode').then((m) => ({ default: m.QRCodeView })))

export function InviteLink({ url, expiresAt, shareText }: { url: string; expiresAt: string; shareText: string }) {
  const { t } = useTranslation()
  const lang = useLang()
  const canShare = typeof navigator !== 'undefined' && typeof navigator.share === 'function'
  return (
    <div className="flex flex-col items-center">
      <Suspense fallback={<Skeleton className="size-[216px] rounded-lg" />}>
        <QRCodeView value={url} size={200} label={t('invite.qr')} />
      </Suspense>
      <CopyField value={url} label={t('invite.link')} className="mt-5 w-full" />
      {canShare && (
        <Button
          className="mt-3 w-full"
          variant="tinted"
          size="md"
          icon={<Share aria-hidden className="size-5" />}
          onClick={() => void navigator.share({ title: t('app.name'), text: shareText, url }).catch(() => undefined)}
        >
          {t('invite.share')}
        </Button>
      )}
      <p className="mt-3 px-1 text-center type-footnote text-label-2">{t('invite.footnote', { time: fmtDateTime(expiresAt, lang) })}</p>
    </div>
  )
}

/**
 * TimedLink is a one-time link made for someone right now (a device link, a recovery link): the QR code, the link to
 * copy, the share sheet and the time left counting down. Once it has expired the QR
 * code dims and only the footnote and the "expired" line stay; the caller offers a new one.
 */
export function TimedLink({
  url,
  expiresAt,
  shareText,
  footnote,
  qrLabel,
  linkLabel,
}: {
  url: string
  expiresAt: string
  shareText: string
  footnote: ReactNode
  qrLabel: string
  linkLabel: string
}) {
  const { t } = useTranslation()
  const lang = useLang()
  const now = useNow(10_000)
  const left = Date.parse(expiresAt) - now
  const expired = !(left > 0)
  const canShare = typeof navigator !== 'undefined' && typeof navigator.share === 'function'
  return (
    <div className="flex flex-col items-center">
      <div className={cn('transition-opacity duration-300', expired && 'opacity-20')}>
        <Suspense fallback={<Skeleton className="size-[216px] rounded-lg" />}>
          <QRCodeView value={url} size={200} label={qrLabel} />
        </Suspense>
      </div>
      <p role={expired ? 'alert' : undefined} className={cn('mt-3 type-subheadline tabular-nums', expired ? 'text-danger-text' : 'text-label-2')}>
        {expired ? t('link.expired') : t('link.left', { time: fmtDuration(left, lang) })}
      </p>
      {!expired && (
        <>
          <CopyField value={url} label={linkLabel} className="mt-4 w-full" />
          {canShare && (
            <Button
              className="mt-3 w-full"
              variant="tinted"
              size="md"
              icon={<Share aria-hidden className="size-5" />}
              onClick={() => void navigator.share({ title: t('app.name'), text: shareText, url }).catch(() => undefined)}
            >
              {t('invite.share')}
            </Button>
          )}
        </>
      )}
      <p className="mt-3 px-1 text-center type-footnote text-label-2">{footnote}</p>
    </div>
  )
}

/**
 * AppLinkButtons are «Открыть в приложении» (with `appLinks.scheme`) and «Скачать в App Store» (with
 * `appLinks.appStoreUrl`), on an iPhone or iPad; on an Android phone only «Открыть в приложении», and only when the
 * application's app runs there (`appLinks.android`); nothing on a desktop, or without `appLinks`.
 * Opening only navigates to `<scheme>://open?hub=<origin>&kind=connect`: no token, nothing copied (any app may claim
 * the scheme). The app then opens the hub's own page in a system sheet, where the person connects it.
 */
export function AppLinkButtons({ className }: { className?: string }) {
  const { t } = useTranslation()
  const { appLinks } = useApp()
  const device = deviceClass()
  if (!appLinks || !(device === 'ios' || (device === 'android' && appLinks.android))) return null
  const scheme = appLinks.scheme
  // The store link is the App Store's: an iPhone or iPad only.
  const store = device === 'ios' ? appLinks.appStoreUrl : undefined
  if (!scheme && !store) return null
  return (
    <div className={cn('flex w-full flex-col gap-2', className)}>
      {scheme && (
        <Button
          variant="tinted"
          size="md"
          className="w-full"
          icon={<Smartphone aria-hidden className="size-5" />}
          onClick={() => openAppLink(appLinkUrl(scheme, window.location.origin))}
        >
          {t('applinks.open')}
        </Button>
      )}
      {store && (
        <ButtonAnchor href={store} variant="plain" size="md" className="w-full">
          {t('applinks.store')}
        </ButtonAnchor>
      )}
    </div>
  )
}
