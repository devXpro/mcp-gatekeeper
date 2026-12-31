import { act, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useSkeleton } from './hooks'

// useSkeleton: no placeholder for a fast answer, and a placeholder once shown never flashes.

describe('useSkeleton', () => {
  beforeEach(() => vi.useFakeTimers())
  afterEach(() => vi.useRealTimers())

  it('shows nothing for an answer within 150 ms', () => {
    const { result, rerender } = renderHook(({ p }) => useSkeleton(p), { initialProps: { p: true } })
    act(() => vi.advanceTimersByTime(140))
    expect(result.current).toBe(false)
    rerender({ p: false })
    act(() => vi.advanceTimersByTime(500))
    expect(result.current).toBe(false)
  })

  it('keeps a shown placeholder for 300 ms although the answer came sooner', () => {
    const { result, rerender } = renderHook(({ p }) => useSkeleton(p), { initialProps: { p: true } })
    act(() => vi.advanceTimersByTime(160))
    expect(result.current).toBe(true)
    rerender({ p: false })
    act(() => vi.advanceTimersByTime(250))
    expect(result.current).toBe(true)
    act(() => vi.advanceTimersByTime(60))
    expect(result.current).toBe(false)
  })

  it('stays as long as the wait when that is longer', () => {
    const { result, rerender } = renderHook(({ p }) => useSkeleton(p), { initialProps: { p: true } })
    act(() => vi.advanceTimersByTime(2000))
    expect(result.current).toBe(true)
    rerender({ p: false })
    act(() => vi.advanceTimersByTime(1))
    expect(result.current).toBe(false)
  })

  it('with no delay it is there from the first render', () => {
    const { result } = renderHook(() => useSkeleton(true, 0))
    expect(result.current).toBe(true)
  })
})
