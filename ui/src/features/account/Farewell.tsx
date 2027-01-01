import { useQueryClient } from '@tanstack/react-query'
import { HeartCrack } from 'lucide-react'
import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { ButtonLink } from '../../components/ui/button'
import { EmptyState } from '../../components/ui/feedback'

// After "Delete everything" (/account/deleted), or "Delete my account" (/account/deleted?me=1): the family, or the
// person, is gone and so is the session, so this page lives outside the signed-in shell and forgets every cached answer.

export function Farewell() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const me = useSearchParams()[0].get('me') === '1'
  useEffect(() => qc.clear(), [qc])
  return (
    <main className="flex min-h-dvh items-center justify-center px-6">
      <EmptyState
        icon={HeartCrack}
        title={t(me ? 'leave.done.title' : 'delete.done.title')}
        text={t(me ? 'leave.done.text' : 'delete.done.text')}
        action={
          <ButtonLink to="/login" replace variant="tinted" size="lg">
            {t('common.close')}
          </ButtonLink>
        }
      />
    </main>
  )
}
