import { nothing } from '../../lib/screen'
import { describe, expect, it } from 'vitest'
import { scrollKey } from './scrollkey'

// The router keeps scroll positions by key, for the life of the tab: what gets its old position back, and what does not.

describe('scrollKey', () => {
  const page = { page: 'connect', depth: 0, reads: nothing }

  it('is the page, and its id when it has one: going back is where the page was left', () => {
    expect(scrollKey({ pathname: '/connect', hash: '' }, page, undefined)).toBe('connect:')
    expect(scrollKey({ pathname: '/tab/vault', hash: '' }, { page: 'tab', depth: 0, reads: nothing }, 'vault')).toBe('tab:vault')
    expect(scrollKey({ pathname: '/x', hash: '' }, undefined, undefined)).toBe('/x')
  })

  it('of a link to a place on the page is of this page load alone: an earlier visit never moves it', () => {
    const key = scrollKey({ pathname: '/connect', hash: '#vault' }, page, undefined)
    expect(key).not.toBe('connect:')
    expect(key).toContain('#vault')
    expect(key).toContain(String(performance.timeOrigin))
    expect(key).toBe(scrollKey({ pathname: '/connect', hash: '#vault' }, page, undefined))
  })
})
