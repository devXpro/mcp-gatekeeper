// Dates, times and quotes: Intl in the UI language (each language's BCP 47 locale, i18n/languages.ts), 24 h times
// in every language.

import { languageInfo } from '../i18n/languages'
import type { Lang } from './types'

const locale = (lang: Lang) => languageInfo(lang).locale

export function fmtTime(iso: string, lang: Lang) {
  return new Intl.DateTimeFormat(locale(lang), { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(
    new Date(iso),
  )
}

/** fmtDate is "15 ноября" / "15 November", with the year only when it is not the current one. */
export function fmtDate(iso: string, lang: Lang, now = new Date()) {
  const d = new Date(iso)
  const opts: Intl.DateTimeFormatOptions = { day: 'numeric', month: 'long' }
  if (d.getFullYear() !== now.getFullYear()) opts.year = 'numeric'
  return new Intl.DateTimeFormat(locale(lang), opts).format(d)
}

export function fmtDateTime(iso: string, lang: Lang) {
  return new Intl.DateTimeFormat(locale(lang), {
    day: 'numeric',
    month: 'long',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).format(new Date(iso))
}

/**
 * fmtRelative is "сейчас", "2 мин назад", "3 дня назад", "через 20 ч" within 7 days, then the date. Russian minutes,
 * hours and days are written here (no abbreviation dots, days in full words); every other language says them as Intl's
 * short style does.
 */
export function fmtRelative(iso: string, lang: Lang, now = Date.now()) {
  const diff = (new Date(iso).getTime() - now) / 1000
  const abs = Math.abs(diff)
  const rtf = new Intl.RelativeTimeFormat(locale(lang), { numeric: 'auto', style: 'short' })
  const say = (n: number, unit: 'minute' | 'hour' | 'day') => (lang === 'ru' ? ruRelative(n, unit) : rtf.format(n, unit))
  if (abs < 45) return rtf.format(0, 'second')
  if (abs < 3600) return say(Math.round(diff / 60), 'minute')
  if (abs < 86400) return say(Math.round(diff / 3600), 'hour')
  if (abs < 7 * 86400) return say(dayDiff(new Date(iso), new Date(now)), 'day')
  return fmtDate(iso, lang, new Date(now))
}

const ruPlural = new Intl.PluralRules('ru')
const RU_DAYS: Record<string, string> = { one: 'день', few: 'дня', many: 'дней', other: 'дня' }

/** ruRelative is "5 мин назад", "через 2 ч", "вчера", "2 дня назад": n units from now, negative in the past. */
function ruRelative(n: number, unit: 'minute' | 'hour' | 'day') {
  // 0 days: more than 24 hours apart within one 25-hour day (the autumn clock change).
  if (unit === 'day' && n === 0) return 'сегодня'
  if (unit === 'day' && Math.abs(n) === 1) return n < 0 ? 'вчера' : 'завтра'
  const abs = Math.abs(n)
  const word = unit === 'minute' ? 'мин' : unit === 'hour' ? 'ч' : RU_DAYS[ruPlural.select(abs)]
  const amount = `${abs}\u00a0${word}`
  return n < 0 ? `${amount} назад` : `через ${amount}`
}

/** dayDiff counts calendar days from now to d (negative in the past). */
export function dayDiff(d: Date, now: Date) {
  const a = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime()
  const b = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime()
  return Math.round((a - b) / 86400000)
}

/**
 * quote wraps a name the way the language does: «ёлочки», “curly”, „Gänsefüßchen“… In a right-to-left language the
 * name is also isolated (FSI … PDI, the plain-text <bdi>), so a Latin name or one ending in digits keeps its order.
 */
export function quote(text: string, lang: Lang) {
  const { quotes, dir } = languageInfo(lang)
  const inner = dir === 'rtl' ? `⁨${text}⁩` : text
  return `${quotes[0]}${inner}${quotes[1]}`
}

/**
 * ltr isolates a left-to-right value put into a sentence (an address, a host, a code) when the language is right to
 * left (LRI … PDI), so its dots, colons and digits keep their order; in a left-to-right language it is the text as is.
 */
export function ltr(text: string, lang: Lang) {
  return languageInfo(lang).dir === 'rtl' ? `⁦${text}⁩` : text
}

/** count turns "a count or the list itself" (some admin fields) into a number. */
export function count(v: number | unknown[] | null | undefined) {
  if (typeof v === 'number') return v
  return Array.isArray(v) ? v.length : 0
}

/**
 * fmtDuration is a time span to the minute in the language's own short units ("23 ч 59 мин", "23 hrs 59 mins"),
 * rounded up, so a link that still works never reads "0 min". Hours are left out under an hour, minutes on the hour.
 */
export function fmtDuration(ms: number, lang: Lang) {
  const loc = locale(lang)
  const total = Math.max(1, Math.ceil(ms / 60_000))
  const h = Math.floor(total / 60)
  const m = total % 60
  const unit = (unit: 'hour' | 'minute', v: number) => new Intl.NumberFormat(loc, { style: 'unit', unit, unitDisplay: 'short' }).format(v)
  const parts = [h > 0 ? unit('hour', h) : '', m > 0 ? unit('minute', m) : ''].filter(Boolean)
  return new Intl.ListFormat(loc, { type: 'unit', style: 'narrow' }).format(parts)
}
