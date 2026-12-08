// Motion tokens. The app is wrapped in <MotionConfig reducedMotion="user">.

import type { Transition } from 'motion/react'

export const spring = {
  snappy: { type: 'spring', visualDuration: 0.22, bounce: 0.12 },
  smooth: { type: 'spring', visualDuration: 0.32, bounce: 0 },
  sheet: { type: 'spring', visualDuration: 0.38, bounce: 0.1 },
  success: { type: 'spring', visualDuration: 0.5, bounce: 0.35 },
} satisfies Record<string, Transition>

export const fade = {
  fast: { duration: 0.15, ease: 'easeOut' },
} satisfies Record<string, Transition>

/** How the page changed: deeper in a tab, back up, or another tab. */
export type Direction = 'push' | 'pop' | 'tab'

/**
 * inlineSign is 1 in a left-to-right document and -1 in a right-to-left one (<html dir="rtl">): the sign of a
 * horizontal motion offset that follows the reading direction. Read when the animation starts.
 */
export function inlineSign() {
  return typeof document !== 'undefined' && document.documentElement.dir === 'rtl' ? -1 : 1
}

/** pageVariants slide a page's content 24 px on push and pop, from the reading direction's end; the shell's wrapper does the fade. */
export const pageVariants = {
  enter: (dir: Direction) => ({ x: (dir === 'push' ? 24 : dir === 'pop' ? -24 : 0) * inlineSign() }),
  center: { x: 0, transition: spring.smooth },
  exit: { x: 0 },
}
