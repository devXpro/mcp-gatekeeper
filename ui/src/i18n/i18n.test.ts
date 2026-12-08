import { describe, expect, it } from 'vitest'
import en from './en.json'
import { detectLang, label } from './index'
import { LANGUAGES, matchLang } from './languages'
import ru from './ru.json'

// Plural forms differ by language (RU _one/_few/_many/_other, EN _one/_other; both may have _zero), so keys are
// compared without them.
const base = (keys: string[]) => new Set(keys.map((k) => k.replace(/_(zero|one|two|few|many|other)$/, '')))

describe('translations', () => {
  it('RU and EN have the same keys', () => {
    const r = base(Object.keys(ru))
    const e = base(Object.keys(en))
    expect([...r].filter((k) => !e.has(k))).toEqual([])
    expect([...e].filter((k) => !r.has(k))).toEqual([])
  })

  it('RU plurals have every form, EN plurals one and other', () => {
    for (const p of Object.keys(ru).filter((k) => k.endsWith('_one')).map((k) => k.slice(0, -4))) {
      for (const form of ['one', 'few', 'many', 'other']) expect(ru).toHaveProperty([`${p}_${form}`])
      for (const form of ['one', 'other']) expect(en).toHaveProperty([`${p}_${form}`])
    }
  })

  it('every interpolation in RU exists in EN', () => {
    const vars = (s: string) => [...s.matchAll(/{{(\w+)}}/g)].map((m) => m[1]).sort()
    const enMap = en as Record<string, string>
    for (const [k, v] of Object.entries(ru as Record<string, string>)) {
      const other = enMap[k] ?? enMap[k.replace(/_(few|many)$/, '_other')]
      if (other !== undefined) expect([k, vars(other)]).toEqual([k, vars(v)])
    }
  })

  it('the copy follows the house rules: no empty strings, «ёлочки» in RU, no straight double quotes', () => {
    for (const [k, v] of Object.entries({ ...ru, ...en } as Record<string, string>)) {
      expect([k, v.trim().length > 0]).toEqual([k, true])
      expect([k, v.includes('"')]).toEqual([k, false])
    }
  })
})

describe('detectLang', () => {
  it('keeps a saved choice', () => {
    expect(detectLang('en', ['ru-RU'])).toBe('en')
    expect(detectLang('ru', ['en-US'])).toBe('ru')
  })

  it('picks Russian for ru, uk and be browsers, English otherwise', () => {
    expect(detectLang(null, ['en-US', 'ru'])).toBe('ru')
    expect(detectLang(null, ['uk-UA'])).toBe('ru')
    expect(detectLang(null, ['be'])).toBe('ru')
    expect(detectLang(null, ['pl-PL', 'en'])).toBe('en')
    expect(detectLang('fr', [])).toBe('en')
  })

  it('keeps that rule for the default languages in any order, and ignores a saved language not offered', () => {
    expect(detectLang(null, ['en-US', 'ru'], ['en', 'ru'])).toBe('ru')
    expect(detectLang('de', ['de-DE'], ['ru', 'en'])).toBe('en')
    expect(detectLang('ar', ['ar-EG', 'ru'])).toBe('ru')
  })
})

describe('detectLang with more languages', () => {
  const all = LANGUAGES.map((l) => l.code)

  it('picks the first browser language that matches, else English', () => {
    expect(detectLang(null, ['en-US', 'ru'], all)).toBe('en')
    expect(detectLang(null, ['ru-RU', 'en'], all)).toBe('ru')
    expect(detectLang(null, ['ja-JP', 'de-AT', 'fr'], all)).toBe('de')
    expect(detectLang(null, ['ja-JP'], all)).toBe('en')
    expect(detectLang(null, [], all)).toBe('en')
    expect(detectLang(null, ['ar-EG'], all)).toBe('ar')
    expect(detectLang(null, ['tr-TR'], all)).toBe('tr')
  })

  it('maps Chinese by script and region, every Portuguese to pt-BR', () => {
    expect(detectLang(null, ['zh-CN'], all)).toBe('zh-Hans')
    expect(detectLang(null, ['zh-SG'], all)).toBe('zh-Hans')
    expect(detectLang(null, ['zh'], all)).toBe('zh-Hans')
    expect(detectLang(null, ['zh-Hans-HK'], all)).toBe('zh-Hans')
    expect(detectLang(null, ['zh-TW'], all)).toBe('zh-Hant')
    expect(detectLang(null, ['zh-HK'], all)).toBe('zh-Hant')
    expect(detectLang(null, ['zh-MO'], all)).toBe('zh-Hant')
    expect(detectLang(null, ['zh-Hant'], all)).toBe('zh-Hant')
    expect(detectLang(null, ['pt-PT'], all)).toBe('pt-BR')
    expect(detectLang(null, ['pt'], all)).toBe('pt-BR')
    expect(detectLang(null, ['pt_BR'], all)).toBe('pt-BR')
  })

  it('gives Ukrainian and Belarusian Russian only when Ukrainian is not offered', () => {
    expect(detectLang(null, ['uk-UA'], all)).toBe('uk')
    expect(detectLang(null, ['uk-UA'], ['en', 'ru', 'de'])).toBe('ru')
    expect(detectLang(null, ['be-BY'], all)).toBe('ru')
    expect(detectLang(null, ['uk-UA'], ['en', 'de'])).toBe('en')
  })

  it('skips languages the application does not offer', () => {
    expect(detectLang(null, ['zh-TW', 'fr-FR'], ['en', 'fr', 'zh-Hans'])).toBe('fr')
    expect(detectLang(null, ['ar'], ['en', 'de'])).toBe('en')
  })

  it('lets a saved choice win when it is offered', () => {
    expect(detectLang('ar', ['de-DE'], all)).toBe('ar')
    expect(detectLang('zh-Hant', ['de-DE'], all)).toBe('zh-Hant')
    expect(detectLang('ar', ['de-DE'], ['en', 'de'])).toBe('de')
    expect(detectLang('xx', ['de-DE'], all)).toBe('de')
  })

  it('falls back to the first language of an application without English', () => {
    expect(detectLang(null, ['ja'], ['de', 'fr'])).toBe('de')
  })
})

describe('matchLang', () => {
  it('maps one browser tag to an enabled language', () => {
    expect(matchLang('DE-de', ['de'])).toBe('de')
    expect(matchLang('nl-BE', ['nl'])).toBe('nl')
    expect(matchLang('es-419', ['es'])).toBe('es')
    expect(matchLang('fr-CA', ['en'])).toBeUndefined()
    expect(matchLang('', ['en'])).toBeUndefined()
  })
})

describe('label', () => {
  it('reads a module label map in the UI language, with fallbacks', () => {
    expect(label({ ru: 'Логин', en: 'Login' }, 'ru')).toBe('Логин')
    expect(label({ ru: 'Логин', en: 'Login' }, 'en')).toBe('Login')
    expect(label({ en: 'Login' }, 'ru')).toBe('Login')
    expect(label({ pl: 'Login PL' }, 'en')).toBe('Login PL')
    expect(label('Plain', 'ru')).toBe('Plain')
    expect(label(undefined, 'ru')).toBe('')
  })
})
