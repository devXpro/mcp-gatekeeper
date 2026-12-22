import { render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ActionSheet } from './sheet'

// On a phone the action sheet sits above the shell's tab bar (`--tab-bar-clear`, the tab bar's height with the safe
// area), and at the bottom of the screen when it opens over another sheet, which covers the tab bar already. jsdom has
// no layout: the tests read the rule the sheet carries; the visual check is in a real browser.

const phone = (query: string) => ({
  matches: !query.includes('min-width'),
  media: query,
  onchange: null,
  addEventListener: () => undefined,
  removeEventListener: () => undefined,
  addListener: () => undefined,
  removeListener: () => undefined,
  dispatchEvent: () => false,
})

function confirm() {
  render(<ActionSheet open title="Remove the passkey?" action="Remove" onConfirm={() => undefined} onCancel={() => undefined} />)
  return screen.getByRole('alertdialog', { name: 'Remove the passkey?' })
}

describe('ActionSheet on a phone', () => {
  beforeEach(() => {
    vi.spyOn(window, 'matchMedia').mockImplementation(phone as unknown as typeof window.matchMedia)
  })
  afterEach(() => {
    vi.restoreAllMocks()
    document.querySelectorAll('dialog[data-test-under]').forEach((d) => d.remove())
  })

  it('sits above the tab bar', () => {
    const sheet = confirm()
    expect(sheet.className).not.toContain('[--tab-bar-clear:0px]')
    const panel = screen.getByRole('button', { name: 'Remove' }).parentElement?.parentElement
    expect(panel?.className).toContain('bottom-[var(--tab-bar-clear,0px)]')
  })

  it('goes to the bottom over another sheet', () => {
    const under = document.createElement('dialog')
    under.setAttribute('data-test-under', '')
    under.setAttribute('open', '')
    document.body.append(under)
    expect(confirm().className).toContain('[--tab-bar-clear:0px]')
  })
})
