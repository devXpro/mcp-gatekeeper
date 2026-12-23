import { afterEach, describe, expect, it } from 'vitest'
import i18n from '../i18n'
import { languageInfo } from '../i18n/languages'
import { fmtDate, fmtDateTime, fmtDuration, fmtRelative, fmtTime, ltr, quote } from './format'

// Dates, times, quotes and plurals in a few of the 14 languages. Times are built in the local zone, so the hours
// read the same wherever the tests run.

const at = new Date(2026, 11, 8, 17, 5).toISOString()
const now = new Date(2026, 11, 8, 18, 0)

describe('Intl formatting per language', () => {
  it('keeps English and Russian as before', () => {
    expect(fmtDate(at, 'en', now)).toBe('8 December')
    expect(fmtDate(at, 'ru', now)).toBe('8 декабря')
    expect(fmtTime(at, 'en')).toBe('17:05')
    expect(fmtTime(at, 'ru')).toBe('17:05')
  })

  it('formats dates in the language, with the year only when it is another', () => {
    expect(fmtDate(at, 'de', now)).toBe('8. Dezember')
    expect(fmtDate(at, 'pl', now)).toBe('8 grudnia')
    expect(fmtDate(at, 'zh-Hans', now)).toBe('12月8日')
    expect(fmtDate(at, 'uk', new Date(2027, 0, 2))).toBe('8 грудня 2026 р.')
  })

  it('writes Arabic with Arabic words and Latin digits, in the Gregorian calendar', () => {
    expect(fmtDate(at, 'ar', now)).toBe('8 ديسمبر')
    expect(fmtTime(at, 'ar')).toBe('17:05')
    expect(fmtDateTime(at, 'ar')).not.toMatch(/[٠-٩]/)
    expect(fmtRelative(new Date(now.getTime() - 3 * 60000).toISOString(), 'ar', now.getTime())).toBe('قبل 3 دقائق')
  })

  it('says relative times in the language', () => {
    const ago = (min: number) => new Date(now.getTime() - min * 60000).toISOString()
    expect(fmtRelative(ago(5), 'de', now.getTime())).toBe('vor 5 Min.')
    expect(fmtRelative(ago(5), 'fr', now.getTime())).toMatch(/^il y a 5\smin$/)
    expect(fmtRelative(ago(5), 'zh-Hant', now.getTime())).toBe('5 分鐘前')
  })
})

describe('fmtRelative in Russian', () => {
  // The hub's copy rule: no abbreviation dots, days in full words with their plural forms. A no-break space keeps the
  // number with its unit.
  const t = now.getTime()
  const ago = (sec: number) => new Date(t - sec * 1000).toISOString()
  const say = (sec: number) => fmtRelative(ago(sec), 'ru', t).replace(/\u00a0/g, ' ')

  it.each([1, 2, 5, 11, 21, 22, 25])('%i minutes and hours have no dot', (n) => {
    expect(say(n * 60)).toBe(`${n} мин назад`)
    if (n < 24) expect(say(n * 3600)).toBe(`${n} ч назад`)
  })

  // Days stop at 6: from a week on the date stands in their place, so 11, 21, 22 and 25 days never show.
  it.each([
    [1, 'вчера'],
    [2, '2 дня назад'],
    [5, '5 дней назад'],
    [6, '6 дней назад'],
  ])('%i days are in full words', (n, text) => {
    expect(say(n * 86400)).toBe(text)
  })

  it('says the future with «через»', () => {
    expect(fmtRelative(new Date(t + 5 * 3600000).toISOString(), 'ru', t).replace(/\u00a0/g, ' ')).toBe('через 5 ч')
    expect(fmtRelative(new Date(t + 2 * 86400000).toISOString(), 'ru', t).replace(/\u00a0/g, ' ')).toBe('через 2 дня')
    expect(fmtRelative(new Date(t + 86400000).toISOString(), 'ru', t)).toBe('завтра')
  })

  // The autumn clock change makes a 25-hour day: more than 24 hours apart, yet the same calendar day.
  it('says «сегодня» for more than 24 hours within one 25-hour day', () => {
    const zone = process.env.TZ
    process.env.TZ = 'Europe/Warsaw'
    try {
      const early = new Date(2026, 9, 25, 0, 15)
      const late = new Date(2026, 9, 25, 23, 30)
      expect(late.getTime() - early.getTime()).toBeGreaterThan(24 * 3600000)
      expect(fmtRelative(late.toISOString(), 'ru', early.getTime())).toBe('сегодня')
      expect(fmtRelative(early.toISOString(), 'ru', late.getTime())).toBe('сегодня')
    } finally {
      if (zone === undefined) delete process.env.TZ
      else process.env.TZ = zone
    }
  })

  it('keeps today’s wording under a minute and beyond a week', () => {
    expect(say(10)).toBe('сейчас')
    expect(say(8 * 86400)).toBe(fmtDate(ago(8 * 86400), 'ru', now))
  })

  it('leaves the other languages on Intl’s short style', () => {
    const short = (l: string) => new Intl.RelativeTimeFormat(l, { numeric: 'auto', style: 'short' }).format(-5, 'minute')
    expect(fmtRelative(ago(5 * 60), 'en', t)).toBe(short(languageInfo('en').locale))
    expect(fmtRelative(ago(3 * 86400), 'de', t)).toBe('vor 3 Tagen')
    expect(fmtRelative(ago(5 * 60), 'uk', t)).toMatch(/^5\sхв тому$/)
  })
})

describe('quote and ltr', () => {
  it('uses each language’s quotation marks', () => {
    expect(quote('Dana', 'en')).toBe('“Dana”')
    expect(quote('Dana', 'ru')).toBe('«Dana»')
    expect(quote('Dana', 'de')).toBe('„Dana“')
    expect(quote('Dana', 'pl')).toBe('„Dana”')
    expect(quote('Dana', 'fr')).toBe('« Dana »')
    expect(quote('Dana', 'zh-Hant')).toBe('「Dana」')
  })

  it('isolates a name and an address in Arabic only', () => {
    expect(quote('Dana 2', 'ar')).toBe('«⁨Dana 2⁩»')
    expect(ltr('127.0.0.1:8765', 'ar')).toBe('⁦127.0.0.1:8765⁩')
    expect(ltr('127.0.0.1:8765', 'en')).toBe('127.0.0.1:8765')
  })
})

describe('plurals through i18next', () => {
  const forms = { zero: 'zero', one: 'one', two: 'two', few: 'few', many: 'many', other: 'other' }
  const bundle = (keys: string[]) => Object.fromEntries(keys.map((f) => [`test.n_${f}`, forms[f as keyof typeof forms]]))
  const pick = (lng: string, count: number) => i18n.t('test.n', { lng, count })

  afterEach(() => {
    for (const lng of ['ar', 'uk', 'pl', 'zh-Hans', 'de']) i18n.removeResourceBundle(lng, 'translation')
  })

  it('uses zero, one, two, few, many and other in Arabic', () => {
    i18n.addResourceBundle('ar', 'translation', bundle(['zero', 'one', 'two', 'few', 'many', 'other']))
    expect([0, 1, 2, 3, 11, 100].map((n) => pick('ar', n))).toEqual(['zero', 'one', 'two', 'few', 'many', 'other'])
  })

  it('uses one, few and many in Ukrainian and Polish', () => {
    i18n.addResourceBundle('uk', 'translation', bundle(['one', 'few', 'many', 'other']))
    i18n.addResourceBundle('pl', 'translation', bundle(['one', 'few', 'many', 'other']))
    expect([1, 2, 5, 21].map((n) => pick('uk', n))).toEqual(['one', 'few', 'many', 'one'])
    expect([1, 2, 5, 22, 12].map((n) => pick('pl', n))).toEqual(['one', 'few', 'many', 'few', 'many'])
  })

  it('uses one and other in German, only other in Chinese', () => {
    i18n.addResourceBundle('de', 'translation', bundle(['one', 'other']))
    i18n.addResourceBundle('zh-Hans', 'translation', bundle(['other']))
    expect([1, 2].map((n) => pick('de', n))).toEqual(['one', 'other'])
    expect([1, 2].map((n) => pick('zh-Hans', n))).toEqual(['other', 'other'])
  })
})

describe('fmtDuration', () => {
  const min = 60_000
  it('counts hours and minutes in the language, rounded up, never zero', () => {
    const plain = (s: string) => s.replace(/\s/g, ' ')
    expect(plain(fmtDuration(24 * 60 * min - 1, 'ru'))).toBe('24 ч')
    expect(plain(fmtDuration(23 * 60 * min + 59 * min, 'ru'))).toBe('23 ч 59 мин')
    expect(plain(fmtDuration(5 * min, 'ru'))).toBe('5 мин')
    expect(plain(fmtDuration(1, 'ru'))).toBe('1 мин')
    expect(plain(fmtDuration(90 * min, 'en'))).toBe('1 hr 30 mins')
  })
})
