import { Smartphone } from 'lucide-react'
import { lazy, Suspense, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useApp } from '../../app/context'
import { Button } from '../../components/ui/button'
import { Skeleton } from '../../components/ui/feedback'
import { Sheet, SheetFooter } from '../../components/ui/sheet'
import { appLinkUrl, openAppLink } from '../../lib/applinks'
import { deviceClass } from '../../lib/platform'

// «Подключить приложение» on the passkeys page, only when the application has an app (`appLinks.scheme`). The app
// connects through the hub's own page, so what is offered here is only the way into the app: on an iPhone or iPad
// the app link itself; on a desktop a QR code of that link, which the iPhone camera opens in the app. The link holds
// the hub's address and nothing secret. An Android phone gets the app link like an iPhone only when the application's
// app runs there (`appLinks.android`), and then the QR code's text says "phone"; without it nothing shows on Android.

const QRCodeView = lazy(() => import('../../components/qrcode').then((m) => ({ default: m.QRCodeView })))

export function ConnectAppButton() {
  const { t } = useTranslation()
  const { appLinks } = useApp()
  const [open, setOpen] = useState(false)
  const device = deviceClass()
  const scheme = appLinks?.scheme
  const android = !!appLinks?.android
  if (!scheme || (device === 'android' && !android)) return null
  const url = appLinkUrl(scheme, window.location.origin)
  return (
    <>
      <Button
        className="mt-3 w-full"
        variant="tinted"
        size="md"
        icon={<Smartphone aria-hidden className="size-5" />}
        onClick={() => (device === 'desktop' ? setOpen(true) : openAppLink(url))}
      >
        {t('connectapp.title')}
      </Button>
      <p className="mt-2 px-4 type-footnote text-label-2">{t('connectapp.footer')}</p>
      {device === 'desktop' && (
        <Sheet open={open} onClose={() => setOpen(false)} title={t('connectapp.title')}>
          <div className="flex flex-col items-center">
            <p className="mb-5 px-1 text-center type-subheadline text-label-2">{t(android ? 'connectapp.qr.text.phone' : 'connectapp.qr.text')}</p>
            <Suspense fallback={<Skeleton className="size-[216px] rounded-lg" />}>
              <QRCodeView value={url} size={200} label={t('connectapp.qr')} />
            </Suspense>
          </div>
          <SheetFooter>
            <Button variant="filled" size="lg" onClick={() => setOpen(false)}>
              {t('common.done')}
            </Button>
          </SheetFooter>
        </Sheet>
      )}
    </>
  )
}
