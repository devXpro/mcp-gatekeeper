import { Share, Smartphone } from 'lucide-react'
import { lazy, Suspense, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useApp } from '../app/context'
import { useLang } from '../i18n'
import { appLinkUrl, openAppLink, type AppLinkKind } from '../lib/applinks'
import { copyText } from '../lib/clipboard'
import { cn } from '../lib/cn'
import { fmtDateTime, fmtDuration } from '../lib/format'
import { useNow } from '../lib/hooks'
import { toast } from '../lib/toast'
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
 * copy, the share sheet, the time left counting down, and the application's app links. Once it has expired the QR
 * code dims and only the footnote and the "expired" line stay; the caller offers a new one.
 */
export function TimedLink({
  url,
  expiresAt,
  shareText,
  footnote,
  appLink,
  qrLabel,
  linkLabel,
}: {
  url: string
  expiresAt: string
  shareText: string
  footnote: ReactNode
  /** the kind hint for «Открыть в приложении»; without it no app links show */
  appLink?: AppLinkKind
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
          {appLink && <AppLinkButtons url={url} kind={appLink} className="mt-3" />}
        </>
      )}
      <p className="mt-3 px-1 text-center type-footnote text-label-2">{footnote}</p>
    </div>
  )
}

/**
 * AppLinkButtons are «Открыть в приложении» (with `appLinks.scheme`) and «Скачать в App Store» (with
 * `appLinks.appStoreUrl`); nothing without `appLinks`.
 * Opening copies the whole https link (the app offers to paste it) and then opens `<scheme>://open?hub=…&kind=…`,
 * which never carries the token: another app may own the same scheme.
 */
export function AppLinkButtons({ url, kind, className }: { url: string; kind: AppLinkKind; className?: string }) {
  const { t } = useTranslation()
  const { appLinks } = useApp()
  if (!appLinks) return null
  const { scheme } = appLinks
  const open = async (scheme: string) => {
    if (await copyText(url)) toast(t('applinks.copied'), 'info')
    openAppLink(appLinkUrl(scheme, url, kind))
  }
  return (
    <div className={cn('flex w-full flex-col gap-2', className)}>
      {scheme && (
        <Button variant="tinted" size="md" className="w-full" icon={<Smartphone aria-hidden className="size-5" />} onClick={() => void open(scheme)}>
          {t('applinks.open')}
        </Button>
      )}
      {appLinks.appStoreUrl && (
        <ButtonAnchor href={appLinks.appStoreUrl} variant="plain" size="md" className="w-full">
          {t('applinks.store')}
        </ButtonAnchor>
      )}
    </div>
  )
}
