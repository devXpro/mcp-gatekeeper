import { useQueryClient } from '@tanstack/react-query'
import { TriangleAlert } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import { Button, ButtonLink } from '../../components/ui/button'
import { TextField } from '../../components/ui/controls'
import { Sheet, SheetFooter } from '../../components/ui/sheet'
import { features } from '../../config'
import { useStepUp } from '../auth/stepup'
import { useLang } from '../../i18n'
import { api, isApiError } from '../../lib/api'
import { errorText } from '../../lib/errors'
import { quote } from '../../lib/format'
import { spring } from '../../lib/motion'
import { qk, useAccount, useMe } from '../../lib/queries'
import type { SelfDelete } from '../../lib/types'

// "Delete my account" (docs/NATIVE.md, Deleting your own account; people.Options.SelfDelete): offered on /account
// when GET /api/account carries `self_delete`. The person types their own name and confirms with a passkey; their
// passkeys, sessions and connections go, the family and its data stay. The last owner is pointed to "Delete
// everything", the hub's administrator is told why not. After it, the farewell page (/account/deleted?me=1).

export function LeaveSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  return (
    <Sheet open={open} onClose={onClose} title={t('leave.row')}>
      <LeaveFlow onClose={onClose} />
    </Sheet>
  )
}

function LeaveFlow({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const lang = useLang()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { withStepUp } = useStepUp()
  const me = useMe().data
  const a = useAccount().data
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  // A refusal the server answered since the account was read (another owner left meanwhile).
  const [refused, setRefused] = useState<SelfDelete>()
  const state = refused ?? a?.self_delete
  const name = me?.person.name ?? ''
  const family = quote(a?.name ?? me?.account.name ?? '', lang)

  const remove = async () => {
    setBusy(true)
    setError(undefined)
    try {
      const done = await withStepUp(async () => {
        await api.del('/me', { confirm: typed.trim() })
        return true
      }, t('stepup.action.leave'))
      if (!done) return
      navigate('/account/deleted?me=1', { replace: true })
    } catch (err) {
      if (isApiError(err, 'last_owner') || isApiError(err, 'superadmin')) {
        setRefused(err.code as SelfDelete)
        void qc.invalidateQueries({ queryKey: qk.account })
      } else setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  if (state === 'last_owner' || state === 'superadmin') {
    const deleteAll = state === 'last_owner' && me?.person.role === 'owner' && features().accountDelete
    return (
      <>
        <p className="prose-ru px-1 type-callout">{state === 'last_owner' ? t('leave.last_owner', { family }) : t('leave.superadmin')}</p>
        <SheetFooter>
          <div className="flex flex-col gap-2">
            {deleteAll && (
              <ButtonLink to="/account/delete" variant="destructive" size="lg" onClick={onClose}>
                {t('account.delete')}
              </ButtonLink>
            )}
            <Button variant="filled" size="lg" onClick={onClose}>
              {t('common.done')}
            </Button>
          </div>
        </SheetFooter>
      </>
    )
  }

  const matches = name !== '' && typed.trim() === name
  return (
    <>
      <div className="flex gap-3 rounded-lg bg-surface-1 p-4">
        <TriangleAlert aria-hidden className="mt-0.5 size-6 shrink-0 text-danger" />
        <div>
          <p className="type-headline">{t('leave.headline', { family })}</p>
          <p className="prose-ru mt-1 type-subheadline text-label-2">{t('leave.text')}</p>
        </div>
      </div>
      <div className="mt-6">
        <TextField
          label={t('leave.type', { name })}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          placeholder={name}
          autoComplete="off"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
        />
      </div>
      <AnimatePresence>
        {error && (
          <motion.p
            role="alert"
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            exit={{ opacity: 0, height: 0 }}
            transition={spring.smooth}
            className="mt-4 overflow-hidden px-1 type-footnote text-danger-text"
          >
            {error}
          </motion.p>
        )}
      </AnimatePresence>
      <SheetFooter>
        <div className="flex flex-col gap-2">
          <Button variant="destructive-filled" size="lg" disabled={!matches} loading={busy} onClick={() => void remove()}>
            {t('leave.button')}
          </Button>
          <p className="px-1 text-center type-footnote text-label-2">{t('delete.footnote')}</p>
        </div>
      </SheetFooter>
    </>
  )
}
