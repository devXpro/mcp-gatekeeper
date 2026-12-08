import i18n, { type BackendModule } from 'i18next'
import { useSyncExternalStore } from 'react'
import { initReactI18next } from 'react-i18next'
import { storageKey } from '../config'
import type { Lang } from '../lib/types'
import en from './en.json'
import { DEFAULT_LANGUAGES, isLang, langDir, LANGUAGES, matchLang } from './languages'
import ru from './ru.json'

// The language is the person's choice in this browser (localStorage "<prefix>.lang") among the application's
// languages; without one, the browser's. With the default languages (ru, en) the rule is the old one: Russian for
// anyone whose browser speaks Russian, Ukrainian or Belarusian anywhere in its list, English otherwise. With more,
// the first of navigator.languages that matches an enabled language (matchLang), else English. The application's
// pre-paint script (e.g. public/theme.js) applies the same rule to <html lang> and <html dir> before the first paint.
//
// English and Russian are bundled; every other language is its own chunk, loaded when it is chosen (a Russian
// browser never downloads Arabic). i18next switches only once the chunk is there, and a missing or empty string
// falls back to English, then Russian.

type Dict = Record<string, string>

/** Strings are flat key → text maps per language; an application's strings extend and override the package's. */
export type Strings = Partial<Record<Lang, Dict>>

/**
 * The package's bundled strings (English and Russian), for an application that checks its merged copy (e.g. that
 * RU and EN have the same keys). The other languages load with loadPackageStrings().
 */
export const packageStrings: Record<'ru' | 'en', Dict> = { ru, en }

// One dynamic import per language: the application's bundler makes each a chunk of its own.
const LOADERS: Record<Exclude<Lang, 'ru' | 'en'>, () => Promise<{ default: Dict }>> = {
  uk: () => import('./uk.json'),
  de: () => import('./de.json'),
  pl: () => import('./pl.json'),
  es: () => import('./es.json'),
  fr: () => import('./fr.json'),
  it: () => import('./it.json'),
  'pt-BR': () => import('./pt-BR.json'),
  nl: () => import('./nl.json'),
  tr: () => import('./tr.json'),
  ar: () => import('./ar.json'),
  'zh-Hans': () => import('./zh-Hans.json'),
  'zh-Hant': () => import('./zh-Hant.json'),
}

const loaded: Partial<Record<Lang, Dict>> = { ru, en }

/** loadPackageStrings returns the package's own strings of a language, loading its chunk if needed. */
export async function loadPackageStrings(lang: Lang): Promise<Dict> {
  const have = loaded[lang]
  if (have) return have
  const strings = (await LOADERS[lang as keyof typeof LOADERS]()).default
  loaded[lang] = strings
  return strings
}

let enabled: readonly Lang[] = DEFAULT_LANGUAGES
let extra: Strings = {}

/** enabledLanguages is what the application offers (configure({ languages })), in its order; ru and en by default. */
export function enabledLanguages(): readonly Lang[] {
  return enabled
}

/** setEnabledLanguages checks and keeps configure()'s `languages`. */
export function setEnabledLanguages(list: readonly Lang[] | undefined) {
  if (!list) {
    enabled = DEFAULT_LANGUAGES
    return
  }
  const unknown = list.filter((l) => !isLang(l))
  if (unknown.length || list.length === 0) {
    throw new Error(`@devxpro/mcp-gatekeeper-ui: configure({ languages }) needs codes of LANGUAGES, got ${JSON.stringify(list)}`)
  }
  enabled = [...new Set(list)]
}

const isDefaultSet = (list: readonly Lang[]) => list.length === 2 && list.includes('ru') && list.includes('en')

/** The language without a choice and without a match: English, or the application's first when it has no English. */
const fallbackOf = (list: readonly Lang[]): Lang => (list.includes('en') ? 'en' : list[0])

/**
 * detectLang picks the UI language: the saved choice when it is one of the enabled languages, else the browser's
 * best enabled match, else English. `enabled` defaults to the application's languages.
 */
export function detectLang(saved: string | null, languages: readonly string[], list: readonly Lang[] = enabled): Lang {
  if (isLang(saved) && list.includes(saved)) return saved
  if (isDefaultSet(list)) return languages.some((l) => /^(ru|uk|be)\b/i.test(l)) ? 'ru' : 'en'
  for (const tag of languages) {
    const hit = matchLang(tag, list)
    if (hit) return hit
  }
  return fallbackOf(list)
}

function initialLang(): Lang {
  let saved: string | null = null
  try {
    saved = localStorage.getItem(storageKey('lang'))
  } catch {
    // storage blocked: detect
  }
  const nav = typeof navigator === 'undefined' ? ['ru'] : navigator.languages?.length ? navigator.languages : [navigator.language]
  return detectLang(saved, nav)
}

// The lazy languages come through an i18next backend, so i18n.changeLanguage (the package's or the application's)
// loads the chunk first and switches after; the application's strings of that language go on top.
const lazyBackend: BackendModule = {
  type: 'backend',
  init: () => undefined,
  read(lng, _ns, callback) {
    if (!isLang(lng)) {
      callback(null, {})
      return
    }
    loadPackageStrings(lng).then(
      (strings) => callback(null, { ...strings, ...extra[lng] }),
      (err: unknown) => callback(err instanceof Error ? err : new Error(String(err)), false),
    )
  },
}

/** applyDocumentLang keeps <html lang> and <html dir> in step with the UI language. */
function applyDocumentLang(lang: string) {
  if (typeof document === 'undefined' || !isLang(lang)) return
  document.documentElement.lang = lang
  document.documentElement.dir = langDir(lang)
}

/**
 * initI18n starts i18next with the package's strings and the application's on top (configure() calls it). The promise
 * resolves once the starting language is loaded: at once for English and Russian.
 */
export function initI18n(strings: Strings = {}): Promise<void> {
  extra = strings
  if (i18n.isInitialized) {
    // configure() ran before (tests, hot reload): replace the strings, keep the language.
    for (const [lang, pkg] of Object.entries(loaded) as [Lang, Dict][]) {
      i18n.addResourceBundle(lang, 'translation', { ...pkg, ...extra[lang] }, true, true)
    }
    return Promise.resolve()
  }
  i18n.on('languageChanged', applyDocumentLang)
  // Keys are flat ("connect.chatgpt" and "connect.chatgpt.hint" both exist), so the key separator is off.
  return i18n
    .use(lazyBackend)
    .use(initReactI18next)
    .init({
      resources: { ru: { translation: { ...ru, ...extra.ru } }, en: { translation: { ...en, ...extra.en } } },
      partialBundledLanguages: true,
      lng: initialLang(),
      // Russian is complete on its own; English falls back to Russian (an application's key may exist only there),
      // every other language to English, then Russian.
      fallbackLng: { ru: [], en: ['ru'], default: ['en', 'ru'] },
      supportedLngs: LANGUAGES.map((l) => l.code),
      load: 'currentOnly',
      keySeparator: false,
      nsSeparator: false,
      interpolation: { escapeValue: false },
      returnNull: false,
      // "" in a locale file means "not translated yet": English shows instead.
      returnEmptyString: false,
      initAsync: false,
    })
    .then(() => undefined)
}

export function currentLang(): Lang {
  const l = i18n.language
  if (isLang(l)) return l
  return enabled.includes('ru') ? 'ru' : fallbackOf(enabled)
}

/** useLang re-renders on a language switch. */
export function useLang(): Lang {
  return useSyncExternalStore(
    (l) => {
      i18n.on('languageChanged', l)
      return () => i18n.off('languageChanged', l)
    },
    currentLang,
    currentLang,
  )
}

/** useDir is the writing direction of the UI language, for what CSS cannot mirror (motion offsets, arrow keys). */
export function useDir(): 'ltr' | 'rtl' {
  return langDir(useLang())
}

/**
 * setLanguage switches the UI without a reload and remembers the choice. A language that is not bundled loads first,
 * and the UI, <html lang> and <html dir> switch together once it is there; the promise resolves then.
 */
export async function setLanguage(lang: Lang): Promise<void> {
  try {
    localStorage.setItem(storageKey('lang'), lang)
  } catch {
    // storage blocked: the choice lasts for this page only
  }
  if (i18n.language === lang) {
    applyDocumentLang(lang)
    return
  }
  await i18n.changeLanguage(lang)
}

/** label picks the text of a label map ({"ru": …, "en": …}) in the UI language; a string is used as is. */
export function label(v: string | Record<string, string> | undefined, lang: Lang): string {
  if (!v) return ''
  if (typeof v === 'string') return v
  return v[lang] ?? v.en ?? v.ru ?? Object.values(v)[0] ?? ''
}

export default i18n
