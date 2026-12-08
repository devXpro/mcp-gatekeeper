// The languages the package knows: each with its own name for the picker, the BCP 47 locale Intl formats with, its
// direction, its quotation marks and the plural forms its strings carry. Plain data with no imports at run time, so
// scripts (scripts/sync-locales.ts) and tests read it too.

import type { Lang } from '../lib/types'

/** A plural category of Intl.PluralRules, the suffix of an i18next plural key ("people_few"). */
export type PluralForm = 'zero' | 'one' | 'two' | 'few' | 'many' | 'other'

export interface LanguageInfo {
  code: Lang
  /** the language's name in itself (endonym), as the language picker shows it */
  name: string
  /** the BCP 47 locale of dates, times and relative times */
  locale: string
  dir: 'ltr' | 'rtl'
  /** the opening and closing quotation marks around a name (quote()) */
  quotes: readonly [string, string]
  /**
   * the plural forms a counted key has in this language (`<key>_<form>`): the categories Intl.PluralRules picks for
   * whole numbers up to 1000, and `other`, which i18next falls back to (fractions in ru, uk and pl; millions, "many",
   * in es, fr, it and pt). `_zero` may be added in any language as a special text for 0.
   */
  plurals: readonly PluralForm[]
}

const ONE_OTHER = ['one', 'other'] as const
const SLAVIC = ['one', 'few', 'many', 'other'] as const

/**
 * LANGUAGES lists every language of the package, in the order a picker shows them when the application names no order.
 *
 * Arabic uses Latin digits (`ar-u-nu-latn`): the numbers i18next puts into strings ({{count}}, steps) are Latin, and
 * so are the codes, addresses and ports the screens show, so dates in Arabic-Indic digits would mix two digit systems
 * on one screen. The plain `ar` locale (not `ar-SA`) also keeps the Gregorian calendar.
 */
export const LANGUAGES: readonly LanguageInfo[] = [
  { code: 'en', name: 'English', locale: 'en-GB', dir: 'ltr', quotes: ['“', '”'], plurals: ONE_OTHER },
  { code: 'ru', name: 'Русский', locale: 'ru-RU', dir: 'ltr', quotes: ['«', '»'], plurals: SLAVIC },
  { code: 'uk', name: 'Українська', locale: 'uk-UA', dir: 'ltr', quotes: ['«', '»'], plurals: SLAVIC },
  { code: 'de', name: 'Deutsch', locale: 'de-DE', dir: 'ltr', quotes: ['„', '“'], plurals: ONE_OTHER },
  { code: 'pl', name: 'Polski', locale: 'pl-PL', dir: 'ltr', quotes: ['„', '”'], plurals: SLAVIC },
  { code: 'es', name: 'Español', locale: 'es-ES', dir: 'ltr', quotes: ['«', '»'], plurals: ONE_OTHER },
  { code: 'fr', name: 'Français', locale: 'fr-FR', dir: 'ltr', quotes: ['« ', ' »'], plurals: ONE_OTHER },
  { code: 'it', name: 'Italiano', locale: 'it-IT', dir: 'ltr', quotes: ['«', '»'], plurals: ONE_OTHER },
  { code: 'pt-BR', name: 'Português (Brasil)', locale: 'pt-BR', dir: 'ltr', quotes: ['“', '”'], plurals: ONE_OTHER },
  { code: 'nl', name: 'Nederlands', locale: 'nl-NL', dir: 'ltr', quotes: ['‘', '’'], plurals: ONE_OTHER },
  { code: 'tr', name: 'Türkçe', locale: 'tr-TR', dir: 'ltr', quotes: ['“', '”'], plurals: ONE_OTHER },
  {
    code: 'ar',
    name: 'العربية',
    locale: 'ar-u-nu-latn',
    dir: 'rtl',
    quotes: ['«', '»'],
    plurals: ['zero', 'one', 'two', 'few', 'many', 'other'],
  },
  { code: 'zh-Hans', name: '简体中文', locale: 'zh-Hans-CN', dir: 'ltr', quotes: ['“', '”'], plurals: ['other'] },
  { code: 'zh-Hant', name: '繁體中文', locale: 'zh-Hant-TW', dir: 'ltr', quotes: ['「', '」'], plurals: ['other'] },
]

/** DEFAULT_LANGUAGES is what an application offers unless it names its own: Russian and English, as before the option existed. */
export const DEFAULT_LANGUAGES: readonly Lang[] = ['ru', 'en']

const BY_CODE = new Map<string, LanguageInfo>(LANGUAGES.map((l) => [l.code, l]))

export function isLang(v: unknown): v is Lang {
  return typeof v === 'string' && BY_CODE.has(v)
}

export function languageInfo(lang: Lang): LanguageInfo {
  return BY_CODE.get(lang) ?? LANGUAGES[0]
}

/** langDir is the writing direction of a language: "rtl" for Arabic. */
export function langDir(lang: Lang): 'ltr' | 'rtl' {
  return languageInfo(lang).dir
}

/**
 * matchLang maps one browser language tag (navigator.languages) to an enabled language, or undefined:
 * zh-Hans/zh-CN/zh-SG/zh → zh-Hans, zh-Hant/zh-TW/zh-HK/zh-MO → zh-Hant, every pt → pt-BR, uk → uk or else ru,
 * be → ru, otherwise the primary language subtag.
 */
export function matchLang(tag: string, enabled: readonly Lang[]): Lang | undefined {
  const parts = tag.trim().replace(/_/g, '-').toLowerCase().split('-')
  const want = (l: Lang) => (enabled.includes(l) ? l : undefined)
  switch (parts[0]) {
    case 'zh': {
      const rest = parts.slice(1)
      const hant = !rest.includes('hans') && (rest.includes('hant') || rest.some((p) => p === 'tw' || p === 'hk' || p === 'mo'))
      return want(hant ? 'zh-Hant' : 'zh-Hans')
    }
    case 'pt':
      return want('pt-BR')
    case 'uk':
      return want('uk') ?? want('ru')
    case 'be':
      return want('ru')
    default:
      return isLang(parts[0]) ? want(parts[0]) : undefined
  }
}
