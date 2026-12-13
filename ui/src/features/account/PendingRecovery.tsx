import { TriangleAlert } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useLang } from '../../i18n'
import { fmtDateTime } from '../../lib/format'
import { useNow } from '../../lib/hooks'
import { useMe } from '../../lib/queries'
import { shownName } from '../../lib/names'

// A recovery link made for the signed-in person that still waits (docs/NATIVE.md, The notice): GET /api/me carries
// `pending_recovery` while one exists. Someone who can still sign in may not have asked for it, so the person sees it
// here, on the account and passkeys pages, and is told whom to ask. Read only: the person cannot withdraw it.

export function PendingRecoveryBanner() {
  const { t } = useTranslation()
  const lang = useLang()
  const now = useNow()
  const pending = useMe().data?.pending_recovery
  if (!pending || !(Date.parse(pending.expires_at) > now)) return null
  return (
    <div role="note" className="mb-6 flex items-start gap-3 rounded-lg bg-surface-2 p-3.5 ring-[0.5px] ring-separator">
      <TriangleAlert aria-hidden className="mt-0.5 size-5 shrink-0 text-warning" />
      <p className="min-w-0 flex-1 type-subheadline">
        {t('recovery.pending.text', { name: shownName(pending.created_by.name, t), time: fmtDateTime(pending.expires_at, lang) })}
      </p>
    </div>
  )
}
