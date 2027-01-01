import type { ComponentProps } from 'react'
import { useContext } from 'react'
import { NavLink, type Link } from 'react-router'
import { AppContext } from '../../app/context'
import { cn } from '../../lib/cn'

/** LIT is a pressed row's fill, kept while what the press opens is on its way. */
export const LIT = 'bg-[var(--row-pressed)]'

/**
 * WarmLink is a link to a screen that is read ahead on intent: its code with the pointer over it or the keyboard on it,
 * its data once a press starts (a hover reads nothing: moving over a long list must not spend the person's read limit).
 * After the tap the old screen stays until the new one is whole, and the link stays lit, as a row does on an iPhone.
 */
export function WarmLink({ to, className, ...rest }: Omit<ComponentProps<typeof Link>, 'to' | 'className'> & { to: string; className?: string }) {
  const warm = useContext(AppContext)?.warm
  const code = () => warm?.(to, true)
  return <NavLink to={to} end className={({ isPending }) => cn(className, isPending && LIT)} onPointerEnter={code} onFocus={code} onPointerDown={() => warm?.(to)} {...rest} />
}
