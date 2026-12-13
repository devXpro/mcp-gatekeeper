import { describe, expect, it } from 'vitest'
import { hasVisibleCharacter, nameError, nameProblem, shownName } from './names'

const t = ((key: string, opts?: { max?: number }) => (opts?.max ? `${key}:${opts.max}` : key)) as never

// Characters are written as escapes, so this file carries no invisible character itself.
const visible: Record<string, string> = {
  latin: 'Alice',
  cyrillic: '\u{410}\u{43b}\u{438}\u{441}\u{430}',
  cjk: '\u{7231}\u{4e3d}\u{4e1d}',
  arabic: '\u{623}\u{644}\u{64a}\u{633}',
  'emoji only': '\u{1F3E0}',
  'emoji with joiners': '\u{1F468}\u{200d}\u{1F469}\u{200d}\u{1F467}',
  'a letter then a zero-width space': 'A\u{200b}',
  'a letter with its combining mark': 'e\u{301}',
}
const invisible: Record<string, string> = {
  empty: '',
  spaces: '   ',
  'no-break and ideographic spaces': '\u{a0}\u{3000}\u{2003}',
  'zero-width space': '\u{200b}',
  'zero-width joiners and BOM': '\u{200c}\u{200d}\u{feff}',
  'word joiner': '\u{2060}',
  'right-to-left mark': '\u{200f}',
  'bidi override': '\u{202e}\u{2066}',
  'hangul filler': '\u{3164}',
  'halfwidth hangul filler': '\u{ffa0}',
  'variation selector': '\u{fe0f}',
  'tag characters': '\u{e0001}\u{e0041}\u{e007f}',
  'soft hyphen': '\u{ad}',
  'a combining mark alone': '\u{301}',
  'marks after invisible characters': '\u{200b}\u{301}',
  'a mix': ' \u{200b}\u{2060}\u{3164}\u{fe0f}\u{202e}\t',
}

describe('hasVisibleCharacter', () => {
  for (const [name, v] of Object.entries(visible)) it(`sees ${name}`, () => expect(hasVisibleCharacter(v)).toBe(true))
  for (const [name, v] of Object.entries(invisible)) it(`does not see ${name}`, () => expect(hasVisibleCharacter(v)).toBe(false))
})

describe('nameProblem', () => {
  it('says what is wrong with a name', () => {
    expect(nameProblem('  ')).toBe('required')
    expect(nameProblem('x'.repeat(41))).toBe('long')
    expect(nameProblem('\u{200b}\u{2060}')).toBe('invisible')
    expect(nameProblem('\u{3164}')).toBe('invisible')
    expect(nameProblem(' Alice ')).toBeUndefined()
    expect(nameProblem('\u{1F3E0}')).toBeUndefined()
  })

  it('counts characters, not UTF-16 units', () => {
    expect(nameProblem('\u{1F3E0}'.repeat(40))).toBeUndefined()
    expect(nameProblem('\u{1F3E0}'.repeat(41))).toBe('long')
  })
})

describe('nameError', () => {
  it('is the form text of the problem', () => {
    expect(nameError('', t)).toBe('form.required')
    expect(nameError('x'.repeat(41), t)).toBe('form.maxLength:40')
    expect(nameError('\u{200b}', t)).toBe('form.visible')
    expect(nameError('Alice', t)).toBeUndefined()
  })
})

describe('shownName', () => {
  it('shows a name with something visible as it is, and "Unnamed" otherwise', () => {
    expect(shownName('Alice', t)).toBe('Alice')
    expect(shownName('\u{200b}', t)).toBe('name.unnamed')
    expect(shownName('', t)).toBe('name.unnamed')
    expect(shownName(undefined, t)).toBe('name.unnamed')
  })
})
