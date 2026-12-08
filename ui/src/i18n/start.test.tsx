import { render, screen } from '@testing-library/react'
import { useTranslation } from 'react-i18next'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { TEST_BRAND } from '../test/brand'

// The first start of i18next in a fresh page (a module registry of its own: the shared setup has started it already).
// A saved lazy language is loaded before configure() resolves, and react-i18next sees it as not ready until then,
// so nothing renders in the wrong language.

afterEach(() => {
  localStorage.clear()
  vi.resetModules()
})

async function fresh() {
  vi.resetModules()
  const setup = await import('../setup')
  const i18n = (await import('./index')).default
  return { configure: setup.configure, i18n }
}

describe('the first start', () => {
  it('loads a saved lazy language before configure() resolves', async () => {
    localStorage.setItem('gk-test.lang', 'ar')
    const { configure, i18n } = await fresh()
    const ready = configure({ brand: TEST_BRAND, languages: ['en', 'ar'], strings: { ar: { 'app.hello': 'مرحبا' } } })
    expect(i18n.isInitialized).toBeFalsy()
    await ready
    expect(i18n.isInitialized).toBe(true)
    expect(i18n.language).toBe('ar')
    expect(i18n.hasLoadedNamespace('translation')).toBe(true)
    expect(i18n.t('app.hello')).toBe('مرحبا')
    expect(document.documentElement.dir).toBe('rtl')
  })

  it('renders nothing until the saved lazy language is there: no English first', async () => {
    localStorage.setItem('gk-test.lang', 'ar')
    const { configure } = await fresh()
    const ready = configure({ brand: TEST_BRAND, languages: ['en', 'ar'], strings: { ar: { 'app.hello': 'مرحبا' }, en: { 'app.hello': 'Hello' } } })
    function Hello() {
      const { t } = useTranslation()
      return <p>{t('app.hello')}</p>
    }
    const { container } = render(<Hello />)
    expect(container.textContent).toBe('')
    await ready
    expect(await screen.findByText('مرحبا')).toBeInTheDocument()
    expect(screen.queryByText('Hello')).toBeNull()
  })

  it('is ready at once for the default languages, as before', async () => {
    const { configure, i18n } = await fresh()
    const ready = configure({ brand: TEST_BRAND })
    expect(i18n.isInitialized).toBe(true)
    expect(i18n.language).toBe('en') // jsdom's navigator speaks English
    await ready
  })

  it('ignores a saved language the application does not offer', async () => {
    localStorage.setItem('gk-test.lang', 'ar')
    const { configure, i18n } = await fresh()
    await configure({ brand: TEST_BRAND })
    expect(i18n.language).toBe('en')
    expect(document.documentElement.dir).toBe('ltr')
  })
})
