import { describe, expect, it } from 'vitest'
import pkg from '../../../package.json'
import en from './en.json'
import { loadPackageStrings } from './index'
import { LANGUAGES, type LanguageInfo, type PluralForm } from './languages'

// Every locale file has every key of en.json, with its own language's plural forms and the same placeholders.
// Run `npm run i18n:sync` after adding keys to en.json and ru.json: it adds them, empty, to the other files.

/**
 * The 12 languages besides English and Russian are not translated yet: their values are "" (English shows). G3b
 * removes this flag once they are translated; from then on an empty value fails here as it does in ru and en.
 */
const ALLOW_EMPTY_TRANSLATIONS = false

const PLURAL = /_(zero|one|two|few|many|other)$/
const ORDER: PluralForm[] = ['zero', 'one', 'two', 'few', 'many', 'other']
const enMap: Record<string, string> = en
const vars = (s: string) => [...s.matchAll(/{{(\w+)}}/g)].map((m) => m[1]).sort()

// The plural bases of en.json, and whether each has a `_zero` text (then every language has one).
const bases = new Map<string, boolean>()
for (const key of Object.keys(en)) {
  const m = PLURAL.exec(key)
  if (m) bases.set(key.slice(0, m.index), bases.get(key.slice(0, m.index)) === true || m[1] === 'zero')
}

function expectedKeys(lang: LanguageInfo): string[] {
  const keys = Object.keys(en).filter((k) => !PLURAL.test(k))
  for (const [base, zero] of bases) {
    for (const form of ORDER) if ((form === 'zero' && zero) || lang.plurals.includes(form)) keys.push(`${base}_${form}`)
  }
  return [...new Set(keys)].sort()
}

/** The English text a key of a locale is checked against: the same key, or the plural's `_other`. */
function reference(key: string): string {
  const m = PLURAL.exec(key)
  return enMap[key] ?? (m ? enMap[`${key.slice(0, m.index)}_other`] : undefined) ?? ''
}

describe.each(LANGUAGES.map((l) => [l.code, l] as const))('locale %s', (code, lang) => {
  it('has exactly the keys of en.json, with its plural forms', async () => {
    const strings = await loadPackageStrings(code)
    expect(Object.keys(strings).sort()).toEqual(expectedKeys(lang))
  })

  it('keeps the placeholders of en.json ({{count}} may go in a plural form)', async () => {
    const strings = await loadPackageStrings(code)
    for (const [key, value] of Object.entries(strings)) {
      if (value === '') continue
      const plural = PLURAL.test(key)
      const drop = (v: string[]) => (plural ? v.filter((x) => x !== 'count') : v)
      expect([key, drop(vars(value))]).toEqual([key, drop(vars(reference(key)))])
    }
  })

  it('is complete, or empty only where translations are still allowed to be missing', async () => {
    const strings = await loadPackageStrings(code)
    const empty = Object.entries(strings).filter(([, v]) => v.trim() === '').map(([k]) => k)
    if (code === 'en' || code === 'ru' || !ALLOW_EMPTY_TRANSLATIONS) expect(empty).toEqual([])
    for (const [key, value] of Object.entries(strings)) expect([key, value.includes('"')]).toEqual([key, false])
  })

  it('lists the plural forms Intl.PluralRules picks for whole numbers, and other', () => {
    const rules = new Intl.PluralRules(lang.locale)
    const seen = new Set<string>(['other'])
    for (let n = 0; n <= 1000; n++) seen.add(rules.select(n))
    expect([...seen].sort()).toEqual([...lang.plurals].sort())
  })

  it('is exported by package.json', () => {
    expect(pkg.exports).toHaveProperty([`./i18n/${code}.json`], `./ui/src/i18n/${code}.json`)
  })
})
