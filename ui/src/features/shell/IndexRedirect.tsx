import { Navigate } from 'react-router'
import { useApp } from '../../app/context'
import { useAccount, useMe } from '../../lib/queries'
import { Splash } from './AppShell'
import { useShellTabs } from './usetabs'

/**
 * IndexRedirect is the shell's default page at "/": the redirect to /connect, as always. An application with `useTabs`
 * gets the first visible tab instead (its dynamic tabs first), once the account has loaded, because that is where the
 * application's tabs come from; with no dynamic tab it is /connect again.
 */
export function IndexRedirect() {
  const app = useApp()
  return app.dynamicTabs ? <FirstTab /> : <Navigate to="/connect" replace />
}

function FirstTab() {
  const me = useMe().data
  const account = useAccount()
  // The canvas while the account loads (never an empty frame): the same Splash as the shell's.
  if (!me || account.isPending) return <Splash />
  return <FirstTabOf me={me} />
}

function FirstTabOf({ me }: { me: NonNullable<ReturnType<typeof useMe>['data']> }) {
  const { tabs, dynamic } = useShellTabs(me)
  return <Navigate to={dynamic.length > 0 && tabs[0] ? tabs[0].root : '/connect'} replace />
}
