import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Navigate, useNavigate, useSearchParams } from 'react-router'
import { useApp } from '../../app/context'
import { OfflineScreen } from '../shell/AppShell'
import { isOffline } from '../../lib/api'
import { safeNext } from '../../lib/links'
import { meQuery, useMe } from '../../lib/queries'
import { SignInPanel } from './SignIn'

// Sign in: the app's name and one button. After it, back to where the person was going. The page stays, its button
// waiting, until the next one can be drawn whole: what it needs is read first (the application's `prepare`), and the
// router keeps this page until the next one's loaders are done. So nothing empty shows in between.

/** PREPARE_MS: the longest the sign-in page waits for the next page's data; then that page opens with its placeholder. */
const PREPARE_MS = 4000

export function LoginPage() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [search] = useSearchParams()
  const next = safeNext(search.get('next'))
  const me = useMe()
  const { prepare } = useApp()
  // The person signs in on this page: it leaves when the next one is ready, not when the session is there.
  const [signing, setSigning] = useState(false)

  if (me.data && !signing) return <Navigate to={next} replace />
  if (me.error && isOffline(me.error)) return <OfflineScreen onRetry={() => void me.refetch()} />

  return (
    <main className="flex min-h-dvh flex-col items-center justify-center px-6 pt-[env(safe-area-inset-top)] pb-[max(12vh,env(safe-area-inset-bottom))]">
      <SignInPanel
        title={t('app.name')}
        footnote={t('login.footnote')}
        onSignedIn={async () => {
          setSigning(true)
          try {
            await qc.fetchQuery({ ...meQuery, staleTime: 0 })
          } catch (err) {
            setSigning(false)
            throw err
          }
          if (prepare) await Promise.race([prepare(next).catch(() => undefined), new Promise((r) => setTimeout(r, PREPARE_MS))])
          await navigate(next, { replace: true })
        }}
      />
    </main>
  )
}
