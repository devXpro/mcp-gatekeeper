import { setBrand, setFeatures, type Brand } from './config'
import { initI18n, setEnabledLanguages, type Strings } from './i18n'
import { applyTheme } from './lib/theme'
import type { Lang } from './lib/types'

export interface GatekeeperConfig {
  brand: Brand
  /** the application's strings: new keys and overrides of the package's, per language */
  strings?: Strings
  /**
   * the UI languages the application offers, in the language picker's order (codes of LANGUAGES). Default
   * ['ru', 'en'] with the old detection rule; with any other list the browser's best match among them, else English.
   * Offer a language only when the application's own strings exist in it (or may fall back to English there).
   */
  languages?: readonly Lang[]
  /** people.Options.SingleAccount of the Go side: hides the superadmin's families section */
  singleAccount?: boolean
  /** people.Options.CoOwners of the Go side: the superadmin's invite sheet offers a co-owner */
  coOwners?: boolean
  /** false hides the owner's «Удалить всё»: its section on /account, and /account/delete answers "not found" */
  accountDelete?: boolean
}

/**
 * configure sets the brand and the people options, starts i18next with the package's strings plus the application's
 * and applies the saved appearance. Call it once in the application's entry module, before the first render. The
 * promise resolves once the starting language is loaded: at once for English and Russian; an application that offers
 * other languages awaits it before rendering, so the first paint is never in the wrong language.
 */
export function configure(config: GatekeeperConfig): Promise<void> {
  setBrand(config.brand)
  setFeatures({ singleAccount: config.singleAccount, coOwners: config.coOwners, accountDelete: config.accountDelete })
  setEnabledLanguages(config.languages)
  const ready = initI18n(config.strings)
  applyTheme()
  return ready
}
