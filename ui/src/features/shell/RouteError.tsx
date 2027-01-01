import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useLocation, useRouteError } from 'react-router'
import { Page } from '../../components/page'
import { Button } from '../../components/ui/button'
import { ErrorState } from '../../components/ui/feedback'
import { api, isOffline } from '../../lib/api'
import { useOnBack } from '../../lib/hooks'
import { mayReload, MissingCode, reload } from '../../lib/reload'
import { PageBars } from './bars'

/** RouteError stands in the place of a page that could not be opened, or that threw: the router's own bare page never shows. */
export function RouteError() {
  const { key } = useLocation()
  return useRouteError() instanceof MissingCode ? <LoadAgain key={key} /> : <Failed />
}

/** LoadAgain loads the address from the server, once; while the server is away it waits for it. */
function LoadAgain() {
  const { t } = useTranslation()
  const [state, setState] = useState<'loading' | 'offline' | 'failed'>('loading')
  const [turn, setTurn] = useState(0)
  const again = useCallback(() => setTurn((n) => n + 1), [])
  useEffect(() => {
    let gone = false
    // Loaded from a server that is away, the page would be the browser's own error.
    void api
      .get('/me')
      .then(() => false, isOffline)
      .then((away) => {
        if (gone) return
        if (away) setState('offline')
        else if (mayReload(window.location.href)) reload()
        else setState('failed')
      })
    return () => {
      gone = true
    }
  }, [turn])
  useOnBack(state === 'offline', again)
  if (state === 'loading') return <PageBars />
  if (state === 'failed') return <Failed />
  return (
    <Page title={t('error.title')} largeTitle={false}>
      <ErrorState text={t('error.offline')} onRetry={again} />
    </Page>
  )
}

function Failed() {
  const { t } = useTranslation()
  return (
    <Page title={t('error.title')} largeTitle={false}>
      <ErrorState
        text={t('error.page')}
        action={
          <Button variant="tinted" size="lg" onClick={reload}>
            {t('common.reload')}
          </Button>
        }
      />
    </Page>
  )
}
