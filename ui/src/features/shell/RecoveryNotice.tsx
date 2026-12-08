import { useQueryClient } from '@tanstack/react-query'
import { KeyRound } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '../../components/ui/button'
import { Sheet } from '../../components/ui/sheet'
import { useLang } from '../../i18n'
import { api } from '../../lib/api'
import { fmtDateTime } from '../../lib/format'
import { useSticky } from '../../lib/hooks'
import { qk } from '../../lib/queries'
import type { Me, RecoveryNotice as Notice } from '../../lib/types'

// «Доступ восстановлен» (docs/NATIVE.md, The notice): after someone restored the person's access, GET /api/me carries
// `recovery_notice` until it is acknowledged (DELETE /api/me/recovery-notice). The shell shows it once, over whatever
// page is open, on whichever device signs in first.

export function RecoveryNotice({ me }: { me: Me }) {
  const { t } = useTranslation()
  const lang = useLang()
  const qc = useQueryClient()
  // Acknowledged here: hidden at once, whatever the DELETE answers (the server shows it again next time if it failed).
  const [seen, setSeen] = useState<string>()
  const notice = me.recovery_notice && me.recovery_notice.at !== seen ? me.recovery_notice : undefined
  const shown = useSticky<Notice>(notice)

  const acknowledge = () => {
    if (!notice) return
    setSeen(notice.at)
    qc.setQueryData<Me>(qk.me, (m) => m && { ...m, recovery_notice: undefined })
    void api.del('/me/recovery-notice').catch(() => undefined)
  }

  return (
    <Sheet open={!!notice} onClose={acknowledge} title={t('recovery.notice.title')} hiddenTitle size="alert" titleVariant="small">
      {shown && (
        <div className="flex flex-col items-center px-2 pt-2 text-center">
          <KeyRound aria-hidden className="size-12 text-warning" />
          <p aria-hidden className="mt-3 type-title-3">
            {t('recovery.notice.title')}
          </p>
          <p className="mt-1.5 type-subheadline text-label-2">{t('recovery.notice.text', { name: shown.by.name, when: fmtDateTime(shown.at, lang) })}</p>
          <Button className="mt-6" variant="filled" size="lg" onClick={acknowledge} autoFocus>
            {t('recovery.notice.ok')}
          </Button>
        </div>
      )}
    </Sheet>
  )
}
