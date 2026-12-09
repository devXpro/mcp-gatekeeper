import { useApp, tabVisible, type TabDef } from '../../app/context'
import type { Me } from '../../lib/types'

/**
 * useShellTabs is what the viewer sees, in drawing order: the application's dynamic tabs (`useTabs`), then its static
 * ones (`tabs`), each through tabVisible. `dynamic` is the dynamic part alone.
 */
export function useShellTabs(me: Me): { tabs: TabDef[]; dynamic: TabDef[] } {
  const app = useApp()
  const dynamic = app.useTabs(me).filter((t) => tabVisible(t, me))
  return { tabs: [...dynamic, ...app.tabs.filter((t) => tabVisible(t, me))], dynamic }
}

/**
 * currentTab is the tab a page lights: the route handle's own, else the dynamic tab whose root holds the path (the
 * application's `tab/:id` route cannot name its tab in a static handle). The longest root wins.
 */
export function currentTab(handleTab: string | undefined, dynamic: TabDef[], pathname: string): string | undefined {
  if (handleTab) return handleTab
  let best: TabDef | undefined
  for (const t of dynamic) {
    const inside = pathname === t.root || pathname.startsWith(t.root.endsWith('/') ? t.root : t.root + '/')
    if (inside && (!best || t.root.length > best.root.length)) best = t
  }
  return best?.id
}
