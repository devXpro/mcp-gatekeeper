import { useQueryClient } from '@tanstack/react-query'
import { Link2Off, Smartphone } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useApp } from '../../app/context'
import { Button } from '../../components/ui/button'
import { EmptyState, ErrorState, Skeleton, SuccessCheck } from '../../components/ui/feedback'
import { AppIcon } from '../../components/ui/tile'
import { Halo, Rise, SignInPanel } from '../auth/SignIn'
import { StepUpProvider, useStepUp } from '../auth/stepup'
import { OfflineScreen } from '../shell/AppShell'
import { useLang } from '../../i18n'
import { api, isApiError, isOffline } from '../../lib/api'
import { connectApproved, connectCancelled, goToApp, isCode, readConnectParams, type ConnectParams } from '../../lib/appconnect'
import { errorText } from '../../lib/errors'
import { ltr, quote } from '../../lib/format'
import { qk, useMe } from '../../lib/queries'
import type { Me } from '../../lib/types'

// «Подключить приложение»: the hub's own page that the native app opens in a system sheet (ASWebAuthenticationSession).
// The person signs in with their passkey (when there is no session), reads what the app gets, and agrees. The page then
// asks the server for a one-time code bound to the app's challenge (POST /api/me/app-connect, which needs a fresh
// step-up) and sends the code back to the app through `<scheme>://connect?code=…&state=…&iss=<origin>`. «Отмена» sends
// `error=cancelled` (with `iss` too). The challenge and the state arrive in the URL fragment and are read once, then
// removed from the address bar, like the token of /join. A session the page made itself (a sign-in here, or the
// registration of /join) is signed out right after the answer and before the hand-over, so the sheet leaves no
// session in the browser that the person did not have before; a session that was already there stays.

/** The sheet's own page: /connect-app#c=<challenge>&s=<state>. */
export function ConnectAppPage() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const { appLinks } = useApp()
  const [params] = useState(() => readConnectParams(window.location.hash))
  const me = useMe(typeof params === 'object' && !!appLinks?.scheme)
  // The person signed in on this page: that session ends with the answer.
  const [signedInHere, setSignedInHere] = useState(false)
  // Answered: the consent stays on screen even when the sign-out (or a refetch) turns the session away.
  const [answered, setAnswered] = useState(false)

  // Out of the address bar: no screenshot, history entry or shared link keeps the values.
  useEffect(() => {
    if (window.location.hash) window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search)
  }, [])

  let body: ReactNode
  if (typeof params !== 'object') {
    body = <Problem title={t('appconnect.broken.title')} text={t('appconnect.broken.text')} />
  } else if (!appLinks?.scheme) {
    body = <Problem title={t('appconnect.noapp.title')} text={t('appconnect.noapp.text')} />
  } else if (answered || (me.data && !me.error)) {
    body = <AppConnectConsent params={params} scheme={appLinks.scheme} signOut={signedInHere} onAnswered={() => setAnswered(true)} />
  } else if (isApiError(me.error, 'no_session')) {
    body = (
      <Centered>
        <SignInPanel
          title={t('appconnect.signin.title')}
          subtitle={t('appconnect.signin.text')}
          onSignedIn={async () => {
            setSignedInHere(true)
            await qc.fetchQuery({ queryKey: qk.me, queryFn: () => api.get<Me>('/me'), staleTime: 0 })
          }}
        />
      </Centered>
    )
  } else if (me.error && isOffline(me.error)) {
    return <OfflineScreen onRetry={() => void me.refetch()} />
  } else if (me.error) {
    body = (
      <Centered>
        <ErrorState text={errorText(me.error, t)} onRetry={() => void me.refetch()} />
      </Centered>
    )
  } else {
    body = <Loading />
  }
  return <div className="min-h-dvh">{body}</div>
}

function Centered({ children }: { children: ReactNode }) {
  return (
    <main className="flex min-h-dvh flex-col items-center justify-center px-6 pt-[env(safe-area-inset-top)] pb-[max(12vh,env(safe-area-inset-bottom))]">
      {children}
    </main>
  )
}

function Loading() {
  return (
    <main aria-busy="true" className="mx-auto flex max-w-[480px] flex-col items-center px-6 pt-[calc(56px+env(safe-area-inset-top))]">
      <Skeleton className="size-[88px] rounded-lg" />
      <Skeleton className="mt-8 h-7 w-64" />
      <Skeleton className="mt-3 h-4 w-48" />
    </main>
  )
}

function Problem({ title, text }: { title: string; text: string }) {
  return (
    <Centered>
      <EmptyState icon={Link2Off} iconClassName="text-warning" title={title} text={text} />
    </Centered>
  )
}

type Phase = 'ask' | 'busy' | 'approved' | 'cancelled'

interface ConsentProps {
  params: ConnectParams
  scheme: string
  /** the session was made by this page (a sign-in here, a registration on /join): sign it out before the hand-over */
  signOut: boolean
  /** called once the answer is decided, before the sign-out and the hand-over */
  onAnswered?: () => void
}

/**
 * AppConnectConsent is the question, for a person who is signed in: «Подключить {app} к вашему аккаунту?», on which
 * hub, who and which family, what it means, «Подключить» and «Отмена». /join renders it too, right after a
 * registration.
 */
export function AppConnectConsent(props: ConsentProps) {
  // The page is outside the signed-in shell, so it brings its own step-up sheet.
  return (
    <StepUpProvider>
      <Consent {...props} />
    </StepUpProvider>
  )
}

/** endOwnSession signs out the session the page made; the hand-over goes on whatever the answer. */
async function endOwnSession() {
  try {
    await api.post('/auth/logout', {})
  } catch {
    // offline or already gone: the hand-over still happens
  }
}

function Consent({ params, scheme, signOut, onAnswered }: ConsentProps) {
  const { t } = useTranslation()
  const lang = useLang()
  const qc = useQueryClient()
  const { appLinks } = useApp()
  const { withStepUp } = useStepUp()
  const me = useMe().data
  const [phase, setPhase] = useState<Phase>('ask')
  const [error, setError] = useState<string>()
  const app = appLinks?.name ? ltr(appLinks.name, lang) : undefined
  // The page's own origin: the app checks it against the hub it opened (`iss`), and the person reads its host.
  const { origin, host } = window.location

  // The answer is final: the session the page made ends, then the sheet hands the URL to the app.
  const handOver = async (url: string) => {
    onAnswered?.()
    if (signOut) await endOwnSession()
    goToApp(url)
  }

  const approve = async () => {
    setPhase('busy')
    setError(undefined)
    try {
      // A sign-in or a registration just now counts as a step-up; otherwise 403 step_up_required asks for the passkey
      // once and the call is retried once.
      const res = await withStepUp(
        () => api.post<{ code?: string }>('/me/app-connect', { challenge: params.challenge }),
        t('stepup.action.app_connect'),
      )
      if (res === undefined) {
        // The person cancelled the passkey: nothing was made, both buttons stay.
        setPhase('ask')
        return
      }
      if (!isCode(res.code)) throw new Error('no code')
      setPhase('approved')
      await handOver(connectApproved(scheme, res.code, params.state, origin))
    } catch (err) {
      setPhase('ask')
      if (isApiError(err, 'no_session')) void qc.invalidateQueries({ queryKey: qk.me })
      else setError(isApiError(err, 'conflict') ? t('appconnect.conflict') : errorText(err, t))
    }
  }

  const cancel = () => {
    setPhase('cancelled')
    void handOver(connectCancelled(scheme, params.state, origin))
  }

  if (phase === 'approved' || phase === 'cancelled') {
    // In case the sheet stays open after the hand-over.
    return (
      <Centered>
        <div className="flex w-full max-w-[360px] flex-col items-center text-center">
          <Halo tone={phase === 'approved' ? 'success' : 'accent'}>
            {phase === 'approved' ? <SuccessCheck size={72} /> : <Smartphone aria-hidden className="size-16 text-label-2" strokeWidth={1.5} />}
          </Halo>
          <Rise delay={0.2}>
            <h1 className="mt-8 type-title-1">{t(phase === 'approved' ? 'appconnect.done.title' : 'appconnect.cancelled.title')}</h1>
          </Rise>
          <Rise delay={0.28}>
            <p role="status" className="mt-3 type-callout text-balance text-label-2">
              {t('appconnect.done.text')}
            </p>
          </Rise>
        </div>
      </Centered>
    )
  }

  const busy = phase === 'busy'
  return (
    <Centered>
      <div className="flex w-full max-w-[400px] flex-col items-center text-center">
        <Halo>
          <AppIcon size={88} />
        </Halo>
        <Rise delay={0.08}>
          <h1 className="mt-8 type-title-2 text-balance">{app ? t('appconnect.title', { app }) : t('appconnect.title.neutral')}</h1>
        </Rise>
        <Rise delay={0.1}>
          <p className="mt-2 type-callout text-label-2">{t('appconnect.hub', { host: ltr(host, lang) })}</p>
        </Rise>
        {me && (
          <Rise delay={0.12}>
            <p className="mt-2 type-headline text-balance">{t('consent.subtitle', { family: quote(me.account.name, lang), name: me.person.name })}</p>
          </Rise>
        )}
        <Rise delay={0.16}>
          <p className="prose-ru mt-3 type-callout text-balance text-label-2">
            {t('appconnect.text', { passkeys: quote(t('passkeys.title'), lang), sessions: quote(t('sessions.list.title'), lang) })}
          </p>
        </Rise>
        <Rise delay={0.19}>
          <p className="mt-3 type-callout font-semibold text-balance text-warning-text">
            {app ? t('appconnect.warning', { app, cancel: quote(t('common.cancel'), lang) }) : t('appconnect.warning.neutral', { cancel: quote(t('common.cancel'), lang) })}
          </p>
        </Rise>
        <Rise delay={0.22} className="mt-8 flex w-full flex-col gap-2">
          <Button variant="filled" size="lg" loading={busy} onClick={() => void approve()}>
            {t('appconnect.approve')}
          </Button>
          <Button variant="plain" size="lg" disabled={busy} onClick={cancel}>
            {t('common.cancel')}
          </Button>
        </Rise>
        {error && (
          <p role="alert" className="mt-4 type-footnote text-balance text-danger-text">
            {error}
          </p>
        )}
      </div>
    </Centered>
  )
}
