import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Page, type BackTo } from '../../components/page'
import { Skeleton, SkeletonRows } from '../../components/ui/feedback'

// The placeholders of the pages: still bars in the shape of the page they stand in for (its title, its sections, its
// rows with their tiles). A title the app knows is there already; it does not change when the page comes.

/** BarSection is a grouped list as bars. */
export interface BarSection {
  rows: number
  /** a header over the card */
  header?: boolean
  /** lines of a footer under it */
  footer?: number
  /** two lines in a row (default), or one */
  subtitle?: boolean
  /** the rows' tile: 30 px (default), 44 px, or none */
  icon?: 'sm' | 'md' | false
  /** a value at the rows' end */
  value?: boolean
}

export function BarSections({ sections }: { sections: BarSection[] }) {
  return (
    <div aria-hidden>
      {sections.map((s, i) => (
        <div key={i} className="mt-8">
          {s.header && (
            <div className="px-4 pb-2">
              <Skeleton className="my-1 h-2.5 w-24" />
            </div>
          )}
          <SkeletonRows rows={s.rows} subtitle={s.subtitle} icon={s.icon} value={s.value} />
          {!!s.footer && (
            <div className="px-4 pt-2">
              {Array.from({ length: s.footer }, (_, n) => (
                <Skeleton key={n} className={n === (s.footer ?? 0) - 1 && n > 0 ? 'my-1 h-2.5 w-1/2' : 'my-1 h-2.5 w-full'} />
              ))}
            </div>
          )}
        </div>
      ))}
    </div>
  )
}

const LIST: BarSection[] = [{ rows: 4 }]

/** PageBars is a page's placeholder: its title (a bar when only the answer names it), its way back and its sections. */
export function PageBars({ title, back, sections = LIST, intro, children }: { title?: string; back?: BackTo; sections?: BarSection[]; intro?: boolean; children?: ReactNode }) {
  return (
    <Page title={title ?? ''} back={back} largeTitle={false} busy>
      <h1 className="truncate pt-1 pb-5 type-large-title lg:pt-5">{title ?? <Skeleton className="inline-block h-7 w-40 align-middle" />}</h1>
      {intro && <Skeleton className="ms-4 h-2.5 w-4/5" />}
      <BarSections sections={sections} />
      {children}
    </Page>
  )
}

/** barsOf is PageBars for a page with words of its own: i18n keys of the title and of the page it goes back to. */
export function barsOf(title: string, back: { to: string; label: string } | undefined, sections?: BarSection[], intro?: boolean) {
  return function Bars() {
    const { t } = useTranslation()
    return <PageBars title={t(title)} back={back && { to: back.to, label: t(back.label) }} sections={sections} intro={intro} />
  }
}
