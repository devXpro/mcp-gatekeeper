// Brings every locale file of ui/src/i18n but en.json and ru.json (written by hand) in line with en.json: every key of
// en.json, with the plural forms of the file's language (LANGUAGES[].plurals, plus `_zero` where en.json has one),
// sorted like en.json. Values already there are kept, a new key gets "" (not translated yet: English shows), a key
// gone from en.json is dropped. Run it after adding keys to en.json and ru.json: `npm run i18n:sync`.

import { readFileSync, writeFileSync } from 'node:fs'
import { LANGUAGES, type PluralForm } from '../src/i18n/languages.ts'

const ORDER: PluralForm[] = ['zero', 'one', 'two', 'few', 'many', 'other']
const PLURAL = /_(zero|one|two|few|many|other)$/
const dir = new URL('../src/i18n/', import.meta.url)
const read = (code: string): Record<string, string> => JSON.parse(readFileSync(new URL(`${code}.json`, dir), 'utf8'))

const en = read('en')
// The plural bases of en.json and whether each has a `_zero` text.
const bases = new Map<string, boolean>()
for (const key of Object.keys(en)) {
  const m = PLURAL.exec(key)
  if (!m) continue
  const base = key.slice(0, m.index)
  bases.set(base, bases.get(base) === true || m[1] === 'zero')
}

for (const lang of LANGUAGES) {
  if (lang.code === 'en' || lang.code === 'ru') continue
  let old: Record<string, string> = {}
  try {
    old = read(lang.code)
  } catch {
    // a new language: every value starts empty
  }
  const keys = Object.keys(en).filter((k) => !PLURAL.test(k))
  for (const [base, zero] of bases) {
    for (const form of ORDER) if ((form === 'zero' && zero) || lang.plurals.includes(form)) keys.push(`${base}_${form}`)
  }
  const out: Record<string, string> = {}
  for (const k of [...new Set(keys)].sort()) out[k] = old[k] ?? ''
  writeFileSync(new URL(`${lang.code}.json`, dir), `${JSON.stringify(out, null, 2)}\n`)
}
