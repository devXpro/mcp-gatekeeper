// The name rule of the gatekeeper's server (auth.NormalizeName), as far as a form can say it before sending: a person's
// or a family's name is 1 to 40 characters with at least one a reader can see. The server stays the authority: it also
// refuses control characters, quotes, backslashes and backticks, and answers 400 invalid.

import type { TFunction } from 'i18next'

export const MAX_NAME_LENGTH = 40

// A character that draws something: not a control, format, surrogate, private-use, space or separator character, not
// a default-ignorable code point (Hangul fillers, variation selectors, tag characters, ...) and not a combining mark
// (a mark with no base draws nothing, and a base makes the name visible anyway).
const VISIBLE = /[^\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Zs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{M}]/u

/** hasVisibleCharacter reports whether v has a character a reader can see (so a name made of zero-width ones has not). */
export function hasVisibleCharacter(v: string): boolean {
  return VISIBLE.test(v)
}

/** nameProblem is the problem of a name as typed (trimmed here), or undefined when the form may send it. */
export function nameProblem(v: string): 'required' | 'long' | 'invisible' | undefined {
  const n = v.trim()
  if (n.length < 1) return 'required'
  if ([...n].length > MAX_NAME_LENGTH) return 'long'
  if (!hasVisibleCharacter(n)) return 'invisible'
  return undefined
}

/** nameError is nameProblem as the text a form shows under the field, or undefined. */
export function nameError(v: string, t: TFunction): string | undefined {
  switch (nameProblem(v)) {
    case 'required':
      return t('form.required')
    case 'long':
      return t('form.maxLength', { max: MAX_NAME_LENGTH })
    case 'invisible':
      return t('form.visible')
    default:
      return undefined
  }
}

/**
 * shownName is a person's or a family's name for drawing: the name, or "Unnamed" when it has nothing visible (a name
 * stored before the server refused such names would be drawn as an empty string).
 */
export function shownName(name: string | undefined, t: TFunction): string {
  return name !== undefined && hasVisibleCharacter(name) ? name : t('name.unnamed')
}
