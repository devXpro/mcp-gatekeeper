import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '../../components/ui/button'
import { CopyField } from '../../components/ui/copy'
import { Sheet } from '../../components/ui/sheet'
import { useLang } from '../../i18n'
import { quote } from '../../lib/format'

// The ChatGPT sheet of phones and tablets: ChatGPT's app takes every link to chatgpt.com and cannot add connectors
// (they are added only on the website), so "Connect in ChatGPT" shows where to go and the address to paste. The ChatGPT
// menu names live in the `connect.chatgpt.sheet.*` strings, where they can follow ChatGPT's changes. "chatgpt.com" is
// plain text on purpose: a link would open the app again.

/** Step is one numbered step; the number is a badge, not list markup, so it follows the reading direction. */
function Step({ n, children }: { n: number; children: ReactNode }) {
  return (
    <li className="flex gap-3">
      <span
        aria-hidden
        className="mt-px inline-flex size-6 shrink-0 items-center justify-center rounded-full bg-accent-tint type-footnote font-semibold text-accent-tinted"
      >
        {n}
      </span>
      <div className="min-w-0 flex-1 type-body text-label">{children}</div>
    </li>
  )
}

/**
 * ChatGPTSheet tells a person on a phone or tablet how to add a service to ChatGPT, with its address to copy. With a
 * `name`, step 2 also asks to enter that name, in a copy field of its own above the address's.
 */
export function ChatGPTSheet({ open, address, name, onClose }: { open: boolean; address: string; name?: string; onClose: () => void }) {
  const { t } = useTranslation()
  const lang = useLang()
  return (
    <Sheet
      open={open}
      onClose={onClose}
      title={t('connect.chatgpt.sheet.title')}
      footer={
        <Button variant="filled" size="lg" onClick={onClose}>
          {t('common.done')}
        </Button>
      }
    >
      <p className="type-body text-label-2">
        {t('connect.chatgpt.sheet.lead')}
      </p>
      <ol className="mt-4 flex flex-col gap-4">
        <Step n={1}>{t('connect.chatgpt.sheet.step1')}</Step>
        <Step n={2}>
          <p>{name ? t('connect.chatgpt.sheet.step2.named', { name: quote(name, lang) }) : t('connect.chatgpt.sheet.step2')}</p>
          {name && (
            <>
              <p className="mt-3 px-1 pb-1.5 type-footnote text-label-2">{t('connect.name')}</p>
              <CopyField value={name} label={t('connect.name')} />
              <p className="mt-3 px-1 pb-1.5 type-footnote text-label-2">{t('connect.chatgpt.sheet.url')}</p>
            </>
          )}
          <CopyField className={name ? undefined : 'mt-2.5'} value={address} label={t('connect.address')} />
        </Step>
        <Step n={3}>{t('connect.chatgpt.sheet.step3')}</Step>
      </ol>
    </Sheet>
  )
}
