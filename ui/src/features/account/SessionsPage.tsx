import { useQueryClient } from '@tanstack/react-query'
import type { TFunction } from 'i18next'
import { Globe, Laptop, Smartphone, Tablet, type LucideIcon } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Page } from '../../components/page'
import { ErrorState, SkeletonRows } from '../../components/ui/feedback'
import { Row, Section } from '../../components/ui/list'
import { ActionSheet } from '../../components/ui/sheet'
import { Spinner } from '../../components/ui/spinner'
import { IconTile } from '../../components/ui/tile'
import { useStepUp } from '../auth/stepup'
import { useLogout } from '../shell/AppShell'
import { useLang } from '../../i18n'
import { api, isApiError, seg } from '../../lib/api'
import { errorText } from '../../lib/errors'
import { fmtDate, fmtRelative, quote } from '../../lib/format'
import { useSkeleton, useNow } from '../../lib/hooks'
import { qk, useSessions } from '../../lib/queries'
import { toast } from '../../lib/toast'
import type { Session } from '../../lib/types'

// «Где выполнен вход» (/account/sessions, docs/NATIVE.md, Sessions): the person's own sessions, browsers and the
// application's app, this device first. «Выйти» ends one: this device signs out; another one needs a step-up, so a
// stolen session cannot end the real person's. «Выйти на других устройствах» lives here too.

/** sessionTitle builds the row's words from client, platform and kind; the server's English label is never shown. */
function sessionTitle(s: Pick<Session, 'kind' | 'client' | 'platform'>, t: TFunction): string {
  const client = s.client || t(s.kind === 'app' ? 'sessions.kind.app' : 'sessions.kind.browser')
  return s.platform ? t('sessions.label', { client, platform: s.platform }) : client
}

function glyphFor(s: Session): LucideIcon {
  switch (s.platform) {
    case 'iPhone':
    case 'Android':
      return Smartphone
    case 'iPad':
      return Tablet
    case 'Mac':
    case 'Windows':
    case 'Linux':
    case 'ChromeOS':
      return Laptop
    default:
      return s.kind === 'app' ? Smartphone : Globe
  }
}

export function SessionsPage() {
  const { t } = useTranslation()
  const lang = useLang()
  const qc = useQueryClient()
  const { withStepUp } = useStepUp()
  const logout = useLogout()
  const sessions = useSessions()
  const now = useNow()
  const showSkeleton = useSkeleton(sessions.isPending)
  const [ending, setEnding] = useState<Session>()
  const items = sessions.data ?? []

  const end = async (s: Session) => {
    const label = sessionTitle(s, t)
    try {
      const done = await withStepUp(async () => {
        await api.del(`/me/sessions/${seg(s.id)}`)
        return true
      }, t('stepup.action.session_revoke'))
      if (!done) return
      qc.setQueryData<Session[]>(qk.sessions, (l) => l?.filter((x) => x.id !== s.id))
      toast(t('sessions.signout.done', { label: quote(label, lang) }))
    } catch (err) {
      toast(errorText(err, t), 'warning')
      // 404: it ended meanwhile (expired, or signed out there).
      if (isApiError(err, 'not_found')) void qc.invalidateQueries({ queryKey: qk.sessions })
    }
  }

  return (
    <Page title={t('sessions.list.title')} back={{ to: '/account', label: t('tab.account') }}>
      {sessions.error && !sessions.data ? (
        <ErrorState text={errorText(sessions.error, t)} onRetry={() => void sessions.refetch()} />
      ) : !sessions.data || showSkeleton ? (
        showSkeleton && <SkeletonRows rows={2} />
      ) : (
        <>
          <Section footer={t('sessions.list.footer')}>
            {items.map((s) => {
              const label = sessionTitle(s, t)
              const since = t('sessions.since', { date: fmtDate(s.created_at, lang) })
              return (
                <Row
                  key={s.id}
                  iconInset
                  leading={<IconTile icon={glyphFor(s)} color={s.kind === 'app' ? 'blue' : 'gray'} />}
                  title={label}
                  subtitle={
                    s.current ? (
                      <>
                        <span className="font-semibold text-accent-text">{t('sessions.this')}</span> · {since}
                      </>
                    ) : (
                      `${t('sessions.seen', { time: fmtRelative(s.last_seen_at, lang, now) })} · ${since}`
                    )
                  }
                  trailing={
                    <button
                      type="button"
                      onClick={() => (s.current ? void logout() : setEnding(s))}
                      aria-label={t('sessions.signout.label', { label })}
                      className="inline-flex h-8 items-center rounded-full bg-fill px-3 text-[14px] font-semibold text-danger-text hover:brightness-110"
                    >
                      {t('sessions.signout')}
                    </button>
                  }
                />
              )
            })}
          </Section>
          {items.some((s) => !s.current) && <SignOutOthers footer={t('sessions.revoke.footer')} />}
        </>
      )}
      <ActionSheet
        open={!!ending}
        title={t('sessions.signout.confirm', { label: quote(ending ? sessionTitle(ending, t) : '', lang) })}
        text={t('sessions.signout.text')}
        action={t('sessions.signout')}
        onConfirm={() => {
          const s = ending
          setEnding(undefined)
          if (s) void end(s)
        }}
        onCancel={() => setEnding(undefined)}
      />
    </Page>
  )
}

/**
 * SignOutOthers is «Выйти на других устройствах»: POST /api/me/sessions/revoke ends every session of the person and
 * moves this one into a new session (a rotation: a new cookie, or for a native client a new token in the answer, which
 * a web page never keeps). The list is read again, since this session's id changed.
 */
export function SignOutOthers({ footer }: { footer: string }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const { withStepUp } = useStepUp()
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)

  const run = async () => {
    setConfirm(false)
    setBusy(true)
    try {
      const done = await withStepUp(async () => {
        await api.post<unknown>('/me/sessions/revoke', {})
        return true
      }, t('stepup.action.sessions_revoke'))
      if (!done) return
      toast(t('sessions.done'))
      void qc.invalidateQueries({ queryKey: qk.sessions })
    } catch (err) {
      toast(errorText(err, t), 'warning')
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Section footer={footer}>
        <Row
          onClick={() => setConfirm(true)}
          disabled={busy}
          title={
            <span className="inline-flex items-center gap-2">
              {busy && <Spinner size="sm" />}
              {t('sessions.revoke')}
            </span>
          }
          destructive
          centered
        />
      </Section>
      <ActionSheet
        open={confirm}
        title={t('sessions.confirm')}
        text={t('sessions.confirm.text')}
        action={t('sessions.confirm.action')}
        onConfirm={() => void run()}
        onCancel={() => setConfirm(false)}
      />
    </>
  )
}
