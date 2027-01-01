import { useQueryClient } from '@tanstack/react-query'
import { History, KeyRound, Languages, MailPlus, MonitorSmartphone, Palette, Trash2, UserPlus, UserX } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Page } from '../../components/page'
import { ErrorState } from '../../components/ui/feedback'
import { Row, RowValue, Section } from '../../components/ui/list'
import { ActionSheet } from '../../components/ui/sheet'
import { Avatar, IconTile } from '../../components/ui/tile'
import { useApp } from '../../app/context'
import { features } from '../../config'
import { useStepUp } from '../auth/stepup'
import { useLogout } from '../shell/AppShell'
import { PageBars, type BarSection } from '../shell/bars'
import { useRefresh } from '../shell/Screen'
import { useLang } from '../../i18n'
import { hasEnded, isInactive, mayRecover } from '../../lib/access'
import { api, seg } from '../../lib/api'
import { errorText } from '../../lib/errors'
import { fmtDate, fmtRelative, quote } from '../../lib/format'
import { useNow } from '../../lib/hooks'
import { spring } from '../../lib/motion'
import { qk, useAccount, useMe, usePasskeys, useSessions } from '../../lib/queries'
import { useThemePref } from '../../lib/theme'
import { toast } from '../../lib/toast'
import type { Account, InviteRow, Member } from '../../lib/types'
import { shownName } from '../../lib/names'
import { InviteSheet } from './InviteSheet'
import { LeaveSheet } from './LeaveSheet'
import { LanguageName } from './ChoicePages'
import { PendingRecoveryBanner } from './PendingRecovery'
import { MemberSheet, type MemberOpen } from './MemberSheet'
import { RecoverySheet, RevokeRecoveryButton, type RecoveryTarget } from './RecoverySheet'

// Семья (/account): you, the family's people and open invites, then sign-in («Ключи входа», «Где выполнен вход») and
// appearance, the family's log, sign out, "Delete my account" when the account carries `self_delete`
// (people.Options.SelfDelete) and, for the owner, "Delete everything". With recovery links (member rows carry
// `recovery`) a tap on a person opens their sheet with "Restore access", and a live link shows on the row.

const BARS: BarSection[] = [
  { rows: 1, icon: 'md' },
  { header: true, rows: 4, footer: 2 },
  { header: true, rows: 2, subtitle: false, value: true },
  { rows: 2, subtitle: false },
  { header: true, rows: 2, subtitle: false, value: true },
  { rows: 1, subtitle: false },
]

/** AccountBars is the page's placeholder; the family's name is known once someone is signed in. */
export function AccountBars() {
  const { t } = useTranslation()
  const name = useMe().data?.account.name
  return <PageBars title={name === undefined ? t('account.title') : shownName(name, t)} sections={BARS} />
}

export function AccountPage() {
  const { t } = useTranslation()
  const lang = useLang()
  const qc = useQueryClient()
  const me = useMe().data
  const account = useAccount()
  const passkeys = usePasskeys()
  // «Где выполнен вход» shows unless the server has no sessions list (404 from an older route table).
  const sessions = useSessions()
  const theme = useThemePref()
  const logout = useLogout()
  const { withStepUp } = useStepUp()
  const now = useNow()
  const refresh = useRefresh()
  const [inviting, setInviting] = useState(false)
  const [removing, setRemoving] = useState<Member>()
  const [revoking, setRevoking] = useState<InviteRow>()
  const [detail, setDetail] = useState<MemberOpen>()
  const [recovering, setRecovering] = useState<RecoveryTarget>()
  const [leaving, setLeaving] = useState(false)
  const app = useApp()
  const invitesOff = app.useInvitesDisabled()
  const owner = me?.person.role === 'owner'
  const a = account.data
  // The application has recovery links (people.Options.Recovery): the owner's member rows carry `recovery`.
  const recoveryOn = owner && (a?.members ?? []).some((m) => m.recovery !== undefined)

  /** memberTerm: since when, or (with a catalog) until when or since when the access is over. */
  const memberTerm = (m: Member, inactive: boolean) => {
    const until = m.access_until ? fmtDate(m.access_until, lang, new Date(now)) : ''
    if (inactive) return m.access_until && hasEnded(m, now) ? t('access.ended', { date: until }) : t('access.closed')
    if (m.access_until) return t('access.until', { date: until })
    return t('account.member.since', { date: fmtDate(m.joined_at, lang) })
  }

  const removeMember = async (m: Member) => {
    try {
      const done = await withStepUp(async () => {
        await api.del(`/account/members/${seg(m.id)}`)
        return true
      }, t('stepup.action.remove_member', { name: m.name }))
      if (!done) return
      qc.setQueryData<Account>(qk.account, (x) => x && { ...x, members: (x.members ?? []).filter((p) => p.id !== m.id) })
      void refresh(qk.connections)
      toast(t('account.member.removed', { name: m.name }))
    } catch (err) {
      toast(errorText(err, t), 'warning')
    }
  }

  const revokeInvite = async (inv: InviteRow) => {
    try {
      const done = await withStepUp(async () => {
        await api.del(`/account/invites/${seg(inv.id)}`)
        return true
      }, t('stepup.action.invite_revoke'))
      if (!done) return
      qc.setQueryData<Account>(qk.account, (x) => x && { ...x, invites: (x.invites ?? []).filter((i) => i.id !== inv.id) })
      toast(t('account.invite.revoked'))
    } catch (err) {
      toast(errorText(err, t), 'warning')
    }
  }

  const pageName = a?.name ?? me?.account.name
  return (
    <Page title={pageName === undefined ? t('account.title') : shownName(pageName, t)}>
      <PendingRecoveryBanner />
      {me && (
        <Section>
          <Row
            className="min-h-[68px] [--row-inset:72px]"
            leading={<Avatar id={me.person.id} name={me.person.name} size={44} />}
            title={<span className="type-headline">{shownName(me.person.name, t)}</span>}
            subtitle={[t(`role.${me.person.role}`), me.person.superadmin ? t('role.superadmin') : undefined].filter(Boolean).join(' · ')}
          />
        </Section>
      )}

      {!a ? (
        account.error && (
          <div className="mt-8">
            <ErrorState compact text={errorText(account.error, t)} onRetry={() => refresh(qk.account)} />
          </div>
        )
      ) : (
        <Section
          header={t('account.people')}
          id="account-people"
          footer={owner ? t(app.access ? 'account.people.footer.access' : recoveryOn ? 'account.people.footer.recovery' : 'account.people.footer') : undefined}
        >
          <AnimatePresence initial={false}>
            {(a.members ?? []).map((m) => {
              // With a permission catalog or recovery links a tap opens the person's sheet (term, access, connections;
              // «Восстановить доступ»); without either it offers the removal, as it always did. With co-owners, another
              // owner is the superadmin's to manage (a co-owner may still restore their access).
              const manage = owner && !m.you && (m.role !== 'owner' || !!me?.person.superadmin || !features().coOwners)
              const sheet = app.access || m.recovery !== undefined
              const open = app.access ? owner && !m.you : sheet ? manage || mayRecover(me, m) : manage
              const inactive = app.access && isInactive(m, now)
              const extend = inactive && manage && m.role !== 'owner'
              const live = owner && m.recovery ? m.recovery : undefined
              const row = (
                <Row
                  iconInset
                  leading={
                    inactive ? (
                      <span className="opacity-40">
                        <Avatar id={m.id} name={m.name} size={30} />
                      </span>
                    ) : (
                      <Avatar id={m.id} name={m.name} size={30} />
                    )
                  }
                  title={m.you ? t('account.member.you', { name: shownName(m.name, t) }) : shownName(m.name, t)}
                  titleClassName={inactive ? 'text-label-2' : undefined}
                  subtitle={`${t(`role.${m.role}`)} · ${live ? t('recovery.until', { time: fmtRelative(live.expires_at, lang, now) }) : memberTerm(m, inactive)}`}
                  onClick={open ? () => (sheet ? setDetail({ member: m }) : setRemoving(m)) : undefined}
                  chevron={open && !extend && !live}
                />
              )
              return (
                <motion.div key={m.id} exit={{ opacity: 0, height: 0 }} transition={spring.smooth} className="fh-row overflow-hidden [--row-inset:60px]">
                  {live ? (
                    // A live recovery link: «Отозвать» beside the row.
                    <div className="flex items-center">
                      <div className="min-w-0 flex-1">{row}</div>
                      <span className="me-4">
                        <RevokeRecoveryButton scope="account" person={m} />
                      </span>
                    </div>
                  ) : extend ? (
                    <div className="flex items-center">
                      <div className="min-w-0 flex-1">{row}</div>
                      <button
                        type="button"
                        onClick={() => setDetail({ member: m, extend: true })}
                        aria-label={t('access.extend.label', { name: m.name })}
                        className="me-4 inline-flex h-8 shrink-0 items-center rounded-full bg-accent-tint px-3 text-[14px] font-semibold text-accent-tinted hover:brightness-110"
                      >
                        {t('access.extend')}
                      </button>
                    </div>
                  ) : (
                    row
                  )}
                </motion.div>
              )
            })}
            {(a.invites ?? []).map((inv) => (
              <motion.div key={inv.id} exit={{ opacity: 0, height: 0 }} transition={spring.smooth} className="fh-row overflow-hidden [--row-inset:60px]">
                <Row
                  iconInset
                  leading={<IconTile icon={MailPlus} color="gray" />}
                  title={shownName(inv.name, t)}
                  subtitle={[inv.role === 'owner' ? t('invite.role.owner') : undefined, t('account.invite.until', { time: fmtRelative(inv.expires_at, lang, now) })]
                    .filter(Boolean)
                    .join(' · ')}
                  onClick={owner ? () => setRevoking(inv) : undefined}
                  chevron={owner}
                />
              </motion.div>
            ))}
          </AnimatePresence>
          {owner && (
            <div className="fh-row [--row-inset:60px]">
              {invitesOff ? (
                // The application turned invites off (a home hub's quick-tunnel mode): its reason stands where the button was.
                <Row iconInset leading={<IconTile icon={UserPlus} color="gray" />} title={t('account.invite')} subtitle={invitesOff} disabled />
              ) : (
                <Row iconInset leading={<IconTile icon={UserPlus} color="blue" />} title={t('account.invite')} accent onClick={() => setInviting(true)} />
              )}
            </div>
          )}
        </Section>
      )}

      <Section header={t('account.security')} id="account-security">
        <Row
          to="/account/passkeys"
          iconInset
          leading={<IconTile icon={KeyRound} color="gray" />}
          title={t('passkeys.title')}
          trailing={<RowValue className="tabular-nums">{passkeys.data?.length}</RowValue>}
          chevron
        />
        {sessions.data && (
          <Row
            to="/account/sessions"
            iconInset
            leading={<IconTile icon={MonitorSmartphone} color="blue" />}
            title={t('sessions.list.title')}
            trailing={<RowValue className="tabular-nums">{sessions.data.length}</RowValue>}
            chevron
          />
        )}
      </Section>

      {app.AccountSection && me && <app.AccountSection me={me} />}

      <Section header={t('account.appearance')} id="account-appearance">
        <Row
          to="/account/language"
          iconInset
          leading={<IconTile icon={Languages} color="indigo" />}
          title={t('language.title')}
          trailing={<RowValue><LanguageName lang={lang} /></RowValue>}
          chevron
        />
        <Row
          to="/account/appearance"
          iconInset
          leading={<IconTile icon={Palette} color="purple" />}
          title={t('appearance.title')}
          trailing={<RowValue>{t(`appearance.${theme}`)}</RowValue>}
          chevron
        />
      </Section>

      <Section id="account-log">
        <Row to="/account/audit" iconInset leading={<IconTile icon={History} color="teal" />} title={t(owner ? 'audit.account.title' : 'audit.mine.title')} chevron />
      </Section>

      <Section>
        <Row onClick={() => void logout()} title={t('account.logout')} destructive centered />
      </Section>

      {a?.self_delete && (
        <Section footer={a.self_delete === 'allowed' ? t('leave.footer', { family: quote(a.name, lang) }) : undefined}>
          <Row onClick={() => setLeaving(true)} iconInset leading={<IconTile icon={UserX} color="red" />} title={t('leave.row')} destructive chevron />
        </Section>
      )}

      {owner && a && features().accountDelete && (
        <Section footer={t('account.delete.footer', { family: quote(a.name, lang) })}>
          <Row to="/account/delete" iconInset leading={<IconTile icon={Trash2} color="red" />} title={t('account.delete')} destructive chevron />
        </Section>
      )}

      <InviteSheet open={inviting} onClose={() => setInviting(false)} />
      <LeaveSheet open={leaving} onClose={() => setLeaving(false)} />
      {(app.access || recoveryOn) && (
        <MemberSheet
          open={detail}
          onClose={() => setDetail(undefined)}
          onRemove={(m) => {
            setDetail(undefined)
            setRemoving(m)
          }}
          onRecover={
            recoveryOn
              ? (m) => {
                  setDetail(undefined)
                  setRecovering({ person: m, scope: 'account', live: m.recovery })
                }
              : undefined
          }
        />
      )}
      <RecoverySheet target={recovering} onClose={() => setRecovering(undefined)} />
      <ActionSheet
        open={!!removing}
        title={t('account.member.remove.confirm', { name: removing?.name ?? '' })}
        text={t('account.member.remove.text', { name: removing?.name ?? '' })}
        action={t('account.member.remove')}
        onConfirm={() => {
          const m = removing
          setRemoving(undefined)
          if (m) void removeMember(m)
        }}
        onCancel={() => setRemoving(undefined)}
      />
      <ActionSheet
        open={!!revoking}
        title={t('account.invite.revoke.confirm', { name: revoking?.name ?? '' })}
        text={t('account.invite.revoke.text')}
        action={t('account.invite.revoke')}
        onConfirm={() => {
          const inv = revoking
          setRevoking(undefined)
          if (inv) void revokeInvite(inv)
        }}
        onCancel={() => setRevoking(undefined)}
      />
    </Page>
  )
}
