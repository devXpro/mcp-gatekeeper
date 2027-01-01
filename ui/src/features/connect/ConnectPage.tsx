import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Blocks, ChevronDown, KeyRound, Unplug } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useLocation } from 'react-router'
import { useApp, type Resource } from '../../app/context'
import { AssistantTile } from '../../components/assistant'
import { Page } from '../../components/page'
import { Button, ButtonAnchor } from '../../components/ui/button'
import { CopyField } from '../../components/ui/copy'
import { EmptyState, ErrorState, Skeleton, SkeletonRows, SkeletonText } from '../../components/ui/feedback'
import { Row, Section } from '../../components/ui/list'
import { ActionSheet } from '../../components/ui/sheet'
import { useStepUp } from '../auth/stepup'
import { useLang } from '../../i18n'
import { assistantName } from '../../lib/assistant'
import { api, seg } from '../../lib/api'
import { cn } from '../../lib/cn'
import { copyText } from '../../lib/clipboard'
import { isPhoneOrTablet } from '../../lib/device'
import { errorText } from '../../lib/errors'
import { fmtDate, fmtRelative, quote } from '../../lib/format'
import { SKELETON_DELAY_MS, useNow, useSkeleton } from '../../lib/hooks'
import { spring } from '../../lib/motion'
import { qk, useAccount, useConnections, useMe } from '../../lib/queries'
import { toast } from '../../lib/toast'
import type { Connection } from '../../lib/types'
import { ChatGPTSheet } from './ChatGPTSheet'
import { CHATGPT_URL, claudeConnectorLink } from './links'

// Сервисы (/connect): every resource of the account as a card: its connection address, one tap to add it to ChatGPT
// or Claude (Claude's add dialog opens with the address filled in; for ChatGPT the address is copied and its Plugins
// page opens) and the person's connections with a revoke button (standing keys among them, e.g. legacy keys of ChatGPT
// Sites, revoked by the owner). The application fills the rest through the connect slots (a multi-module hub: the
// status pill, the owner's setup form and the switch).

const noExtra = () => undefined

/** resourceOf reads a connection's resource id (the API sends the id; an object with one is accepted too). */
function resourceOf(c: Connection) {
  return typeof c.resource === 'string' ? c.resource : c.resource.id
}

/** hashTarget is the resource id a `#<id>` deep link names ("" without one). */
function hashTarget(hash: string) {
  const raw = hash.replace(/^#/, '')
  try {
    return decodeURIComponent(raw)
  } catch {
    return raw
  }
}

/** A collapsible card scrolled to by a deep link stops below the fixed nav bar. */
const DEEP_LINK_MARGIN = 'scroll-mt-[calc(56px+env(safe-area-inset-top))]'

/** scrollToTop scrolls a card to the top of the page, under the nav bar (its scroll margin); jsdom has none. */
const scrollToTop = (el: HTMLElement | null) => el?.scrollIntoView?.({ block: 'start' })

/** cardOf is the card of resource id on a collapsible page (its wrapper carries data-resource). */
const cardOf = (id: string) => [...document.querySelectorAll<HTMLElement>('[data-resource]')].find((el) => el.dataset.resource === id) ?? null

/** Controls a slot may put in a card's header: their clicks are theirs, not the header's. */
const CONTROLS = 'a,button,input,select,textarea,label,summary,[role="button"],[role="link"],[role="switch"],[role="checkbox"]'

export function ConnectPage() {
  const { t } = useTranslation()
  const app = useApp()
  const me = useMe().data
  const account = useAccount()
  const connections = useConnections()
  // The card the application adds after the list may still load: the page waits for it, so nothing moves in later.
  const useExtra = app.connect.useExtra ?? noExtra
  const hooked = useExtra(account.data)
  const loading = account.isPending || (!!account.data && hooked === 'pending')
  // After a hold that ran out the person has waited already: the placeholder shows at once.
  const [delay] = useState(() => app.connect.placeholderDelay?.() ?? SKELETON_DELAY_MS)
  const showSkeleton = useSkeleton(loading, delay)
  const qc = useQueryClient()
  const owner = me?.person.role === 'owner'
  const all = account.data ? app.resources(account.data) : []
  // A member sees only what the owner switched on, and what the application lists for them while off; the owner sees
  // everything the hub offers the family.
  const resources = [...all].filter((m) => owner || m.enabled || m.listed).sort((a, b) => Number(b.enabled) - Number(a.enabled) || (a.title ?? a.name).localeCompare(b.title ?? b.name))
  const empty = app.connect.empty?.(me)
  // One more card after the list, under its own heading (a connector made of the others), when the application has one.
  // `useExtra` is the same as a hook (the application's own data); it is there or not for the life of the app.
  const extra = app.connect.useExtra ? (hooked === 'pending' ? undefined : hooked) : account.data ? app.connect.extra?.(account.data) : undefined

  // Collapsible cards start closed; `#<id>` opens that one (also when the hash changes later) and scrolls to it once
  // it is on the page. Nothing is remembered across page loads.
  const collapsible = !!app.connect.collapsible
  // The connect block inside a card collapses on its own option: it opens when a connect flow started here returns,
  // and on a deep link that says the person came from one (`?connected`).
  const collapsibleConnect = !!app.connect.collapsibleConnect
  const deepLinks = collapsible || collapsibleConnect
  const { hash, search } = useLocation()
  const target = deepLinks ? hashTarget(hash) : ''
  const fromFlow = collapsibleConnect && new URLSearchParams(search).has('connected')
  const [opened, setOpened] = useState<ReadonlySet<string>>(() => new Set(target ? [target] : []))
  const [blocksOpen, setBlocksOpen] = useState<ReadonlySet<string>>(() => new Set(fromFlow && target ? [target] : []))
  const [linked, setLinked] = useState(target)
  if (linked !== target) {
    setLinked(target)
    if (target) setOpened((s) => new Set(s).add(target))
    if (target && fromFlow) setBlocksOpen((s) => new Set(s).add(target))
  }

  // A connect flow is pending from a click on an assistant button until a connection of that card appears that was not
  // there before. The person comes back to this page (the window regains focus) or the connection shows up: the card
  // and its block open, so the result is never hidden. Kept in memory only, like the open cards.
  const pending = useRef(new Map<string, { known: ReadonlySet<string>; returned: boolean }>())
  const reveal = useCallback((id: string) => {
    setOpened((s) => (s.has(id) ? s : new Set(s).add(id)))
    setBlocksOpen((s) => (s.has(id) ? s : new Set(s).add(id)))
  }, [])
  const startFlow = (id: string, known: string[]) => pending.current.set(id, { known: new Set(known), returned: false })
  const list = connections.data
  useEffect(() => {
    if (!collapsibleConnect || !list) return
    for (const [id, flow] of pending.current) {
      if (!list.some((c) => resourceOf(c) === id && !flow.known.has(connId(c)))) continue
      pending.current.delete(id)
      reveal(id)
    }
  }, [collapsibleConnect, list, reveal])
  useEffect(() => {
    if (!collapsibleConnect) return
    const back = () => {
      if (document.visibilityState === 'hidden' || pending.current.size === 0) return
      // A window coming back to the front does not always count as a visibility change: read the connections again.
      void qc.invalidateQueries({ queryKey: qk.connections })
      for (const [id, flow] of pending.current) {
        if (flow.returned) continue
        flow.returned = true
        reveal(id)
      }
    }
    window.addEventListener('focus', back)
    document.addEventListener('visibilitychange', back)
    return () => {
      window.removeEventListener('focus', back)
      document.removeEventListener('visibilitychange', back)
    }
  }, [collapsibleConnect, reveal, qc])
  const scrolledTo = useRef('')
  // A hash that changes on the page opens its card with the animation: the page grows only then, so the card is
  // scrolled to again once it has opened, unless the person toggled a card meanwhile.
  const settle = useRef('')
  const toggle = (id: string) => {
    settle.current = ''
    setOpened((s) => {
      const next = new Set(s)
      if (!next.delete(id)) next.add(id)
      return next
    })
  }
  const toggleBlock = (id: string) =>
    setBlocksOpen((s) => {
      const next = new Set(s)
      if (!next.delete(id)) next.add(id)
      return next
    })
  const onOpened = (id: string) => {
    if (settle.current !== id) return
    settle.current = ''
    scrollToTop(cardOf(id))
  }
  // A card is on the page once the list is drawn (not while the page waits for its data or shows its skeleton).
  const shown = !loading && !showSkeleton && (resources.some((m) => m.id === target) || extra?.resource.id === target)
  useLayoutEffect(() => {
    if (!shown || scrolledTo.current === target) return
    scrolledTo.current = target
    settle.current = target
    scrollToTop(cardOf(target))
    // A page that comes whole mounts together with the router's scroll restoration, which puts a new page at its top in
    // the same commit, after this: once more right before the frame is painted, so the card is there from the first one.
    const id = requestAnimationFrame(() => scrollToTop(cardOf(target)))
    return () => cancelAnimationFrame(id)
  }, [shown, target])

  return (
    <Page title={t('connect.title')}>
      {account.error && !account.data ? (
        <ErrorState text={errorText(account.error, t)} onRetry={() => void account.refetch()} />
      ) : showSkeleton ? (
        resources.length > 0 ? (
          <CardsSkeleton resources={resources} introKey={app.connect.placeholderIntroKey ?? 'connect.intro'} />
        ) : (
          <SkeletonRows rows={3} />
        )
      ) : loading || !account.data ? null : resources.length === 0 ? (
        <EmptyState
          icon={Blocks}
          title={t('connect.empty.title')}
          text={t(empty?.textKey ?? (owner || all.length === 0 ? 'connect.empty.text' : 'connect.empty.member'))}
          action={empty?.action}
        />
      ) : (
        <>
          <p className="-mt-3 mb-6 px-1 type-subheadline text-label-2">{t(extra?.introKey ?? 'connect.intro')}</p>
          {resources.map((m, i) => (
            <div
              key={m.id}
              data-resource={deepLinks ? m.id : undefined}
              className={[i > 0 && 'mt-6', deepLinks && DEEP_LINK_MARGIN].filter(Boolean).join(' ') || undefined}
            >
              <ServiceCard
                resource={m}
                owner={owner}
                meId={me?.person.id ?? ''}
                connections={(connections.data ?? []).filter((c) => resourceOf(c) === m.id)}
                connectionsLoading={connections.isPending}
                open={collapsible ? opened.has(m.id) : undefined}
                onToggle={() => toggle(m.id)}
                onOpened={() => onOpened(m.id)}
                blockOpen={collapsibleConnect ? blocksOpen.has(m.id) : undefined}
                onBlockToggle={() => toggleBlock(m.id)}
                onFlowStart={(known) => startFlow(m.id, known)}
              />
            </div>
          ))}
          {extra && (
            <div
              key={extra.resource.id}
              data-resource={deepLinks ? extra.resource.id : undefined}
              className={['mt-8', deepLinks && DEEP_LINK_MARGIN].filter(Boolean).join(' ')}
            >
              {extra.heading ? <h2 className="px-4 pb-2 type-subheadline text-label-2">{extra.heading}</h2> : <div aria-hidden className="mx-4 mb-8 hairline-t" />}
              <ServiceCard
                resource={extra.resource}
                owner={owner}
                meId={me?.person.id ?? ''}
                connections={(connections.data ?? []).filter((c) => resourceOf(c) === extra.resource.id)}
                connectionsLoading={connections.isPending}
                open={collapsible ? opened.has(extra.resource.id) : undefined}
                onToggle={() => toggle(extra.resource.id)}
                onOpened={() => onOpened(extra.resource.id)}
                blockOpen={collapsibleConnect ? blocksOpen.has(extra.resource.id) : undefined}
                onBlockToggle={() => toggleBlock(extra.resource.id)}
                onFlowStart={(known) => startFlow(extra.resource.id, known)}
              />
            </div>
          )}
        </>
      )}
    </Page>
  )
}

/**
 * CardsSkeleton stands in for the page's cards while something of the page is still on its way: each card's header in
 * its own place and size (the account knows their names and descriptions), as still bars, so the cards that replace it
 * move nothing.
 */
function CardsSkeleton({ resources, introKey }: { resources: Resource[]; introKey: string }) {
  const { t } = useTranslation()
  return (
    <div aria-hidden data-cards-skeleton>
      <p className="-mt-3 mb-6 px-1 type-subheadline">
        <SkeletonText>{t(introKey)}</SkeletonText>
      </p>
      {resources.map((m, i) => (
        <div key={m.id} className={cn('flex items-start gap-3 rounded-lg bg-surface-1 px-4 pt-4 pb-3.5', i > 0 && 'mt-6')}>
          <Skeleton className="size-11 shrink-0 rounded-md" />
          <div className="flex min-w-0 flex-1 flex-col">
            <SkeletonText className="w-fit pt-0.5 type-headline">{m.title ?? m.name}</SkeletonText>
            {m.description && <SkeletonText className="mt-0.5 type-subheadline">{m.description}</SkeletonText>}
          </div>
          {/* The room of the chevron, so the lines break where the card's do. */}
          <span className="w-4 shrink-0" />
        </div>
      ))}
    </div>
  )
}

function ServiceCard({
  resource: m,
  owner,
  meId,
  connections,
  connectionsLoading,
  open,
  onToggle,
  onOpened,
  blockOpen,
  onBlockToggle,
  onFlowStart,
}: {
  resource: Resource
  owner: boolean
  meId: string
  connections: Connection[]
  connectionsLoading: boolean
  /** a collapsible card's state; undefined: the card is not collapsible and shows everything */
  open: boolean | undefined
  onToggle: () => void
  /** called when a collapsible card has finished opening */
  onOpened: () => void
  /** the connect block's state; undefined: the block is not collapsible and shows everything */
  blockOpen: boolean | undefined
  onBlockToggle: () => void
  /** called when an assistant button is pressed, with the ids of the connections known then */
  onFlowStart: (known: string[]) => void
}) {
  const { t } = useTranslation()
  const { ResourceTile, connect: slots } = useApp()
  const { Badge, Note, BodyStart, BodyEnd, End } = slots
  const heading = m.title ?? m.name
  const off = m.connectOff
  const panelId = useId()
  const blockId = useId()
  const collapsible = open !== undefined

  // On a phone or tablet the ChatGPT app takes every link to chatgpt.com and cannot add connectors: the button shows a
  // sheet (where to go, the address to copy) instead of linking there.
  const [phoneDevice] = useState(() => isPhoneOrTablet())
  const [sheet, setSheet] = useState(false)
  const showSheet = () => {
    if (blockOpen !== undefined) onFlowStart(connections.map(connId))
    setSheet(true)
  }

  const copyAndOpen = (assistant: 'chatgpt' | 'claude') => {
    if (blockOpen !== undefined) onFlowStart(connections.map(connId))
    // The copy starts inside the click, before the new tab takes the focus; the link itself opens the tab. Claude's
    // link fills the address in by itself, so there the copy is only a fallback and needs no toast.
    void copyText(m.mcp_url).then((ok) => {
      if (ok && assistant === 'chatgpt') toast(t('connect.copied', { assistant: assistantName(assistant) }))
    })
  }

  const assistants = (
    <div className="px-4 pt-3 pb-4">
      {m.connectNote && <p className="px-1 pb-3 type-footnote text-label-2">{t(m.connectNote, { name: m.name })}</p>}
      <p className="px-1 pb-1.5 type-footnote text-label-2">{t('connect.address')}</p>
      <CopyField value={m.mcp_url} label={t('connect.address')} onCopied={() => toast(t('common.copied'))} />
      <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
        {phoneDevice ? (
          <Button
            variant="tinted"
            size="md"
            onClick={showSheet}
            disabled={!!off}
            aria-haspopup="dialog"
            icon={<AssistantTile assistant="chatgpt" size="sm" className="size-6 rounded-[7px] [&_svg]:size-4" />}
          >
            {t('connect.chatgpt')}
          </Button>
        ) : (
          <ButtonAnchor
            {...(off ? { role: 'link', 'aria-disabled': true } : { href: CHATGPT_URL, onClick: () => copyAndOpen('chatgpt') })}
            variant="tinted"
            size="md"
            icon={<AssistantTile assistant="chatgpt" size="sm" className="size-6 rounded-[7px] [&_svg]:size-4" />}
          >
            {t('connect.chatgpt')}
          </ButtonAnchor>
        )}
        <ButtonAnchor
          {...(off ? { role: 'link', 'aria-disabled': true } : { href: claudeConnectorLink(m.name, m.mcp_url), onClick: () => copyAndOpen('claude') })}
          variant="tinted"
          size="md"
          icon={<AssistantTile assistant="claude" size="sm" className="size-6 rounded-[7px] [&_svg]:size-4" />}
        >
          {t('connect.claude')}
        </ButtonAnchor>
      </div>
      <p className="mt-2.5 px-1 type-footnote text-label-2">{t(off ?? slots.hintKey?.(m, owner) ?? (phoneDevice ? 'connect.hint.phone' : 'connect.hint'))}</p>
    </div>
  )
  const list = <Connections resource={m} connections={connections} loading={connectionsLoading} owner={owner} meId={meId} />

  // A collapsible card's header toggles it on a click anywhere but on a control a slot put there. The name is the
  // header's button (keyboard, screen readers), and its focus ring outlines the whole header.
  const onHeaderClick = (e: MouseEvent<HTMLDivElement>) => {
    if (e.target instanceof Element && e.target.closest(CONTROLS)) return
    onToggle()
  }

  return (
    <Section className="mt-0" label={heading}>
      <div
        onClick={collapsible ? onHeaderClick : undefined}
        className={cn(
          'flex items-start gap-3 px-4 pt-4 pb-3.5',
          collapsible &&
            'relative cursor-pointer transition-colors duration-75 select-none active:bg-[var(--row-pressed)] hover:bg-[color-mix(in_srgb,var(--row-pressed)_45%,transparent)]',
        )}
      >
        <ResourceTile id={m.id} size="md" className={m.enabled ? undefined : 'opacity-50'} />
        <div className="flex min-w-0 flex-1 flex-col">
          <div className="flex items-start justify-between gap-2">
            <h2 className="pt-0.5 type-headline">
              {collapsible ? (
                <button
                  type="button"
                  onClick={onToggle}
                  aria-expanded={open}
                  aria-controls={panelId}
                  aria-label={t('connect.toggle', { name: heading })}
                  className="text-start focus-visible:outline-none after:pointer-events-none after:absolute after:inset-0 after:rounded-lg focus-visible:after:outline-2 focus-visible:after:-outline-offset-2 focus-visible:after:outline-accent"
                >
                  {heading}
                </button>
              ) : (
                heading
              )}
            </h2>
            {Badge && <Badge resource={m} owner={owner} />}
          </div>
          {m.description && <p className="mt-0.5 type-subheadline text-label-2">{m.description}</p>}
          {Note && <Note resource={m} owner={owner} />}
        </div>
        {collapsible && (
          <motion.span aria-hidden className="mt-1 flex shrink-0 text-label-3" initial={false} animate={{ rotate: open ? 180 : 0 }} transition={spring.smooth}>
            <ChevronDown className="size-4" strokeWidth={2.5} />
          </motion.span>
        )}
      </div>

      <Collapse open={open} id={panelId} onOpened={onOpened}>
        <AnimatePresence initial={false}>
          {m.enabled && (
            <motion.div
              key="body"
              initial={{ height: 0, opacity: 0 }}
              animate={{ height: 'auto', opacity: 1 }}
              exit={{ height: 0, opacity: 0 }}
              transition={spring.smooth}
              className="overflow-hidden"
            >
              <CardDivider />
              {BodyStart && <BodyStart resource={m} owner={owner} />}
              {blockOpen === undefined ? (
                <>
                  {assistants}
                  <CardDivider />
                  {list}
                </>
              ) : (
                <>
                  <BlockHeader open={blockOpen} id={blockId} connections={connections} loading={connectionsLoading} onToggle={onBlockToggle} />
                  <Collapse open={blockOpen} id={blockId}>
                    <CardDivider />
                    {assistants}
                    <CardDivider />
                    {list}
                  </Collapse>
                </>
              )}
              {BodyEnd && <BodyEnd resource={m} owner={owner} />}
            </motion.div>
          )}
        </AnimatePresence>
        {End && <End resource={m} owner={owner} />}
      </Collapse>
      <ChatGPTSheet open={sheet} address={m.mcp_url} name={m.title && m.title !== m.name ? m.name : undefined} onClose={() => setSheet(false)} />
    </Section>
  )
}

/**
 * Collapse is the part of a card under its header. Not collapsible (open undefined), it is just its children; else
 * they open and close with the body's height and opacity animation.
 */
function Collapse({ open, id, onOpened, children }: { open: boolean | undefined; id: string; onOpened?: () => void; children: ReactNode }) {
  if (open === undefined) return <>{children}</>
  return (
    <AnimatePresence initial={false}>
      {open && (
        <motion.div
          key="panel"
          id={id}
          initial={{ height: 0, opacity: 0 }}
          animate={{ height: 'auto', opacity: 1 }}
          exit={{ height: 0, opacity: 0 }}
          transition={spring.smooth}
          onAnimationComplete={onOpened}
          className="overflow-hidden"
        >
          {children}
        </motion.div>
      )}
    </AnimatePresence>
  )
}

/**
 * BlockHeader is the header of a card's collapsible connect block: a button (aria-expanded) with the block's title and
 * a one-line summary of who is connected, which is always there, open or closed.
 */
function BlockHeader({ open, id, connections, loading, onToggle }: { open: boolean; id: string; connections: Connection[]; loading: boolean; onToggle: () => void }) {
  const { t } = useTranslation()
  const lang = useLang()
  // One name per assistant, however many connections it has; a legacy Site key is named alike for all.
  const names = [...new Set(connections.map((c) => (isSite(c) ? t('connect.site.fallback') : assistantName(c.assistant, c.client_name))))].sort((a, b) => a.localeCompare(b, lang))
  return (
    <button
      type="button"
      onClick={onToggle}
      aria-expanded={open}
      aria-controls={id}
      className="flex w-full items-center gap-3 px-4 py-3 text-start transition-colors duration-75 select-none hover:bg-[color-mix(in_srgb,var(--row-pressed)_45%,transparent)] active:bg-[var(--row-pressed)] focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent"
    >
      <span className="flex min-w-0 flex-1 flex-col">
        <span className="type-subheadline font-semibold">{t('connect.block')}</span>
        {!loading && (
          <span className="type-footnote text-label-2">
            {names.length === 0 ? t('connect.summary.none') : t('connect.summary.some', { names: new Intl.ListFormat(lang, { type: 'conjunction', style: 'narrow' }).format(names) })}
          </span>
        )}
      </span>
      <motion.span aria-hidden className="flex shrink-0 text-label-3" initial={false} animate={{ rotate: open ? 180 : 0 }} transition={spring.smooth}>
        <ChevronDown className="size-4" strokeWidth={2.5} />
      </motion.span>
    </button>
  )
}

/** CardDivider is the hairline between the blocks of a card, inset like a row's. */
export function CardDivider() {
  return <div aria-hidden className="ms-4 hairline-t" />
}

/** connId is the id a connection is revoked by: a grant's id, or `lk_…` for a Site's legacy key. */
const connId = (c: Connection) => c.grant_id || c.id || ''

/** A legacy key of a ChatGPT Site: listed with the connections, revoked by the owner. */
const isSite = (c: Connection) => c.assistant === 'site'

function Connections({ resource: m, connections, loading, owner, meId }: { resource: Resource; connections: Connection[]; loading: boolean; owner: boolean; meId: string }) {
  const { t } = useTranslation()
  const lang = useLang()
  const now = useNow()
  const qc = useQueryClient()
  const { withStepUp } = useStepUp()
  const [revoking, setRevoking] = useState<Connection>()
  const nameOf = (c: Connection) => (isSite(c) ? c.label || c.client_name || t('connect.site.fallback') : assistantName(c.assistant, c.client_name))
  const revoke = useMutation({
    mutationFn: async (c: Connection) => {
      const del = async () => {
        await api.del(`/account/connections/${seg(connId(c))}`)
        return true
      }
      // A Site's key is a standing credential: if the hub asks for Face ID before it goes, the sheet asks.
      return isSite(c) ? withStepUp(del, t('stepup.action.site_revoke')) : del()
    },
    onSuccess: (done, c) => {
      if (!done) return
      qc.setQueryData<Connection[]>(qk.connections, (l) => l?.filter((x) => connId(x) !== connId(c)))
      toast(isSite(c) ? t('connect.site.revoked', { label: quote(nameOf(c), lang) }) : t('connect.revoked', { assistant: nameOf(c) }))
    },
    onError: (err) => toast(errorText(err, t), 'warning'),
  })
  if (loading) return <SkeletonRows rows={1} bare />
  const site = revoking && isSite(revoking)
  return (
    <>
      <div className="px-4 pt-3 pb-1 type-footnote text-label-2">{t('connect.connections')}</div>
      {connections.length === 0 ? (
        <p className="px-4 pb-3.5 type-subheadline text-label-2">{t('connect.connections.none')}</p>
      ) : (
        <AnimatePresence initial={false}>
          {connections.map((c) => {
            const mine = c.person.id === meId
            const key = isSite(c)
            // A grant: your own, or any as the owner. A Site's key: the owner only.
            const canRevoke = key ? owner : mine || owner
            return (
              <motion.div
                key={connId(c)}
                layout
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: 'auto' }}
                exit={{ opacity: 0, height: 0 }}
                transition={spring.smooth}
                className="fh-row overflow-hidden [--row-inset:60px]"
              >
                <Row
                  leading={<AssistantTile assistant={c.assistant} size="sm" />}
                  iconInset
                  subtitleLines={0}
                  title={nameOf(c)}
                  subtitle={[
                    owner && !mine ? c.person.name : undefined,
                    key ? t('connect.site') : c.created_at ? t('connect.connected_on', { date: fmtDate(c.created_at, lang) }) : undefined,
                    c.last_used_at ? t('connect.used', { time: fmtRelative(c.last_used_at, lang, now) }) : undefined,
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                  trailing={
                    canRevoke && (
                      <button
                        type="button"
                        onClick={() => setRevoking(c)}
                        aria-label={
                          key
                            ? t('connect.site.revoke.label', { label: nameOf(c), name: c.person.name })
                            : t('connect.revoke.label', { assistant: nameOf(c), name: c.person.name })
                        }
                        className="inline-flex h-8 items-center gap-1.5 rounded-full bg-fill px-3 text-[14px] font-semibold text-danger-text hover:brightness-110"
                      >
                        {key ? <KeyRound aria-hidden className="size-4" /> : <Unplug aria-hidden className="size-4" />}
                        {key ? t('connect.site.revoke') : t('connect.revoke')}
                      </button>
                    )
                  }
                />
              </motion.div>
            )
          })}
        </AnimatePresence>
      )}
      <ActionSheet
        open={!!revoking}
        title={
          site
            ? t('connect.site.revoke.confirm', { label: quote(nameOf(revoking), lang) })
            : t('connect.revoke.confirm', { assistant: revoking ? nameOf(revoking) : '', module: quote(m.title ?? m.name, lang) })
        }
        text={
          site
            ? t('connect.site.revoke.text')
            : revoking && revoking.person.id !== meId
              ? t('connect.revoke.other', { name: revoking.person.name })
              : t('connect.revoke.text')
        }
        action={site ? t('connect.site.revoke') : t('connect.revoke')}
        onConfirm={() => {
          if (revoking) revoke.mutate(revoking)
          setRevoking(undefined)
        }}
        onCancel={() => setRevoking(undefined)}
      />
    </>
  )
}
