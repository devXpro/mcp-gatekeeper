import { Ellipsis, LogOut } from 'lucide-react'
import { motion } from 'motion/react'
import { useState, type MouseEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useLocation, useNavigate } from 'react-router'
import { Skeleton } from '../../components/ui/feedback'
import { Row, Section } from '../../components/ui/list'
import { Sheet } from '../../components/ui/sheet'
import { AppIcon, Avatar } from '../../components/ui/tile'
import { cn } from '../../lib/cn'
import { fade } from '../../lib/motion'
import { shownName } from '../../lib/names'
import { useApp } from '../../app/context'
import { tabPath, type TabId } from './navstack'
import type { TabDef } from './tabdefs'

/** useTabClick: another tab → its last path; the current tab again → its root and the top (iOS). */
function useTabClick(current: TabId | undefined) {
  const navigate = useNavigate()
  return (e: MouseEvent, tab: TabDef) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return
    e.preventDefault()
    if (tab.id === current) {
      navigate(tab.root)
      window.scrollTo({ top: 0, behavior: 'smooth' })
    } else {
      navigate(tabPath(tab.id, tab.root))
    }
  }
}

/** useTabIntent: the props that read a tab's page ahead on intent: the pointer over it, a press starting, the keyboard on it. */
function useTabIntent() {
  const { warm } = useApp()
  return (tab: TabDef) => {
    const ahead = () => warm(tabPath(tab.id, tab.root))
    return { onPointerEnter: ahead, onPointerDown: ahead, onFocus: ahead }
  }
}

function Dot() {
  return <span aria-hidden className="absolute -top-0.5 -end-1 size-2 rounded-full bg-danger ring-2 ring-[var(--bg)]" />
}

/** The tab bar holds at most this many items; with more tabs the last slot is «Ещё» and the rest sit in its sheet. */
export const TAB_BAR_MAX = 5

const barItem = 'flex flex-1 flex-col items-center justify-center gap-0.5 pt-1 outline-offset-[-2px]'

/** TabBar: the phone and tablet navigation, fixed at the bottom over the content. */
export function TabBar({ tabs, current, badges }: { tabs: TabDef[]; current?: TabId; badges: Partial<Record<TabId, boolean>> }) {
  const { t } = useTranslation()
  const { key } = useLocation()
  const onClick = useTabClick(current)
  const intent = useTabIntent()
  // The sheet is open for the location it was opened on: any navigation closes it, with no effect to do it.
  const [openAt, setOpenAt] = useState<string | null>(null)
  const overflow = tabs.length > TAB_BAR_MAX
  const shown = overflow ? tabs.slice(0, TAB_BAR_MAX - 1) : tabs
  const rest = overflow ? tabs.slice(TAB_BAR_MAX - 1) : []
  const moreActive = rest.some((x) => x.id === current)
  return (
    <div className="fixed inset-x-0 bottom-0 z-30 lg:hidden">
      <nav aria-label={t('nav.sections')} className="material hairline-t pb-[env(safe-area-inset-bottom)]">
        <ul className="mx-auto flex h-[49px] max-w-[600px] items-stretch">
          {shown.map((tab) => {
            const active = tab.id === current
            const Icon = tab.icon
            return (
              <li key={tab.id} className="flex flex-1">
                <Link
                  to={tab.root}
                  {...intent(tab)}
                  onClick={(e) => onClick(e, tab)}
                  aria-current={active ? 'page' : undefined}
                  className={cn(barItem, active ? 'text-accent' : 'text-tab-inactive')}
                >
                  <span className="relative">
                    <Icon aria-hidden className="size-6" strokeWidth={active ? 2.2 : 1.9} />
                    {badges[tab.id] && <Dot />}
                  </span>
                  <span className="type-caption-2">{t(tab.label)}</span>
                </Link>
              </li>
            )
          })}
          {overflow && (
            <li className="flex flex-1">
              <button
                type="button"
                onClick={() => setOpenAt(key)}
                aria-haspopup="dialog"
                aria-current={moreActive ? 'page' : undefined}
                className={cn(barItem, moreActive ? 'text-accent' : 'text-tab-inactive')}
              >
                <span className="relative">
                  <Ellipsis aria-hidden className="size-6" strokeWidth={moreActive ? 2.2 : 1.9} />
                  {rest.some((x) => badges[x.id]) && <Dot />}
                </span>
                <span className="type-caption-2">{t('tab.more')}</span>
              </button>
            </li>
          )}
        </ul>
      </nav>
      {overflow && (
        <Sheet open={openAt === key} onClose={() => setOpenAt(null)} title={t('tab.more')} titleVariant="small">
          <Section label={t('tab.more')}>
            {rest.map((tab) => {
              const active = tab.id === current
              const Icon = tab.icon
              return (
                <Row
                  key={tab.id}
                  // Closed by the tap: the way back to this page does not open it again.
                  onClick={() => setOpenAt(null)}
                  to={active ? tab.root : tabPath(tab.id, tab.root)}
                  title={t(tab.label)}
                  aria-current={active ? 'page' : undefined}
                  accent={active}
                  leading={<Icon aria-hidden className={cn('size-6', active ? 'text-accent' : 'text-label-2')} strokeWidth={2} />}
                  trailing={badges[tab.id] ? <span aria-hidden className="size-2 rounded-full bg-danger" /> : undefined}
                  chevron
                />
              )
            })}
          </Section>
        </Sheet>
      )}
    </div>
  )
}

const SIDEBAR = 'material hairline-e fixed inset-y-0 start-0 z-30 hidden w-[var(--sidebar-w)] flex-col px-3 pt-5 pb-4 lg:flex'

/** EmptySidebar stands in for the sidebar until it is known who signed in and which tabs there are. */
export function EmptySidebar() {
  return (
    <aside aria-hidden className={SIDEBAR}>
      <div className="flex items-center gap-2.5 px-2 pb-6">
        <AppIcon size={30} />
        <Skeleton className="h-3.5 w-28" />
      </div>
    </aside>
  )
}

/** Sidebar: the desktop navigation. */
export function Sidebar({
  tabs,
  current,
  badges,
  familyName,
  person,
  onLogout,
}: {
  tabs: TabDef[]
  current?: TabId
  badges: Partial<Record<TabId, boolean>>
  familyName: string
  person: { id: string; name: string }
  onLogout: () => void
}) {
  const { t } = useTranslation()
  const onClick = useTabClick(current)
  const intent = useTabIntent()
  return (
    <aside className={SIDEBAR}>
      <div className="flex items-center gap-2.5 px-2 pb-6">
        <AppIcon size={30} />
        <span className="truncate type-headline">{shownName(familyName, t)}</span>
      </div>
      <nav aria-label={t('nav.sections')}>
        <ul className="flex flex-col gap-0.5">
          {tabs.map((tab) => {
            const active = tab.id === current
            const Icon = tab.icon
            return (
              <li key={tab.id}>
                <Link
                  to={tab.root}
                  {...intent(tab)}
                  onClick={(e) => onClick(e, tab)}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'relative flex h-9 items-center gap-3 rounded-sm px-2.5 text-[15px] leading-5 transition-colors',
                    active ? 'bg-accent-tint font-semibold text-accent-tinted' : 'text-label hover:bg-fill',
                  )}
                >
                  <Icon aria-hidden className={cn('size-[18px]', active ? 'text-accent' : 'text-label-2')} strokeWidth={2} />
                  <span className="flex-1 truncate">{t(tab.label)}</span>
                  {badges[tab.id] && <span aria-hidden className="size-2 rounded-full bg-danger" />}
                </Link>
              </li>
            )
          })}
        </ul>
      </nav>
      <div className="mt-auto flex items-center gap-2 rounded-md px-2 py-1.5">
        <Avatar id={person.id} name={person.name} size={32} />
        <span className="min-w-0 flex-1 truncate text-[14px] leading-5 font-medium">{shownName(person.name, t)}</span>
        <motion.button
          type="button"
          onClick={onLogout}
          whileTap={{ scale: 0.94 }}
          transition={fade.fast}
          className="inline-flex h-8 items-center gap-1.5 rounded-full px-2.5 text-[13px] font-semibold text-label-2 hover:bg-fill hover:text-label"
        >
          <LogOut aria-hidden className="size-4 rtl:-scale-x-100" />
          {t('account.logout')}
        </motion.button>
      </div>
    </aside>
  )
}
