import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it } from 'vitest'
import { SegmentedControl } from '../components/ui/controls'
import { LanguagePage } from '../features/account/ChoicePages'
import { inlineSign, pageVariants } from '../lib/motion'
import { configure } from '../setup'
import { TEST_BRAND } from '../test/brand'
import i18n, { currentLang, enabledLanguages, setLanguage } from './index'
import { LANGUAGES } from './languages'
import pl from './pl.json'

// The application's languages (configure({ languages })): opt-in, lazy chunks, the fallback to English, and the
// direction of <html> for Arabic.

const ALL = LANGUAGES.map((l) => l.code)

afterEach(async () => {
  configure({ brand: TEST_BRAND })
  await setLanguage('ru')
  localStorage.clear()
})

function renderLanguagePage() {
  return render(
    <MemoryRouter>
      <LanguagePage />
    </MemoryRouter>,
  )
}

describe('the default languages', () => {
  it('are Russian and English, and the picker offers just those, as before', () => {
    expect(enabledLanguages()).toEqual(['ru', 'en'])
    renderLanguagePage()
    const radios = within(screen.getByRole('radiogroup', { name: 'Язык' })).getAllByRole('radio')
    expect(radios.map((r) => r.textContent)).toEqual(['Русский', 'English'])
    expect(screen.getByRole('radio', { name: 'Русский' })).toHaveAttribute('aria-checked', 'true')
  })

  it('keep <html dir> left to right', async () => {
    await setLanguage('en')
    expect(document.documentElement.dir).toBe('ltr')
    expect(document.documentElement.lang).toBe('en')
  })
})

describe('configure({ languages })', () => {
  it('lists the application languages by their own names, in its order, the current one marked', async () => {
    configure({ brand: TEST_BRAND, languages: ['en', 'ar', 'zh-Hant', 'ru'] })
    await setLanguage('en')
    renderLanguagePage()
    const radios = within(screen.getByRole('radiogroup', { name: 'Language' })).getAllByRole('radio')
    expect(radios.map((r) => r.textContent)).toEqual(['English', 'العربية', '繁體中文', 'Русский'])
    expect(screen.getByRole('radio', { name: 'English' })).toHaveAttribute('aria-checked', 'true')
    const arabic = screen.getByText('العربية')
    expect(arabic).toHaveAttribute('lang', 'ar')
    expect(arabic).toHaveAttribute('dir', 'rtl')
  })

  it('refuses a code the package does not know', () => {
    expect(() => configure({ brand: TEST_BRAND, languages: ['en', 'xx' as never] })).toThrow(/languages/)
    expect(() => configure({ brand: TEST_BRAND, languages: [] })).toThrow(/languages/)
  })

  it('switches to a lazy language only once its strings are loaded, with the application strings on top', async () => {
    configure({
      brand: TEST_BRAND,
      languages: ALL,
      strings: { de: { 'app.hello': 'Hallo', 'app.later': '' }, en: { 'app.hello': 'Hello', 'app.later': 'Later' } },
    })
    await setLanguage('en')
    const switching = setLanguage('de')
    // Nothing changes before the chunk is there: no English flash under a German <html lang>.
    expect(currentLang()).toBe('en')
    expect(document.documentElement.lang).toBe('en')
    await switching
    expect(currentLang()).toBe('de')
    expect(document.documentElement.lang).toBe('de')
    expect(localStorage.getItem('gk-test.lang')).toBe('de')
    expect(i18n.t('app.hello')).toBe('Hallo')
    // Not translated yet (""): English shows.
    expect(i18n.t('app.later')).toBe('Later')
  })

  it('loads a lazy language for an application that calls i18n.changeLanguage itself', async () => {
    configure({ brand: TEST_BRAND, languages: ALL })
    await i18n.changeLanguage('pl')
    expect(i18n.hasResourceBundle('pl', 'translation')).toBe(true)
    expect(document.documentElement.lang).toBe('pl')
    expect(i18n.t('login.button')).toBe(pl['login.button'])
  })

  it('keeps Russian on its own: a key missing in Russian is not filled from English', () => {
    configure({ brand: TEST_BRAND, strings: { en: { 'app.only_en': 'Only English' } } })
    expect(i18n.t('app.only_en', { lng: 'ru' })).toBe('app.only_en')
    expect(i18n.t('app.only_en', { lng: 'en' })).toBe('Only English')
  })
})

describe('right to left', () => {
  it('sets <html dir="rtl"> with <html lang="ar">, and back to ltr', async () => {
    configure({ brand: TEST_BRAND, languages: ['en', 'ar'] })
    await setLanguage('ar')
    expect(document.documentElement.lang).toBe('ar')
    expect(document.documentElement.dir).toBe('rtl')
    expect(inlineSign()).toBe(-1)
    expect(pageVariants.enter('push')).toEqual({ x: -24 })
    await setLanguage('en')
    expect(document.documentElement.dir).toBe('ltr')
    expect(inlineSign()).toBe(1)
    expect(pageVariants.enter('push')).toEqual({ x: 24 })
  })

  it('moves a segmented control forward with the left arrow in Arabic', async () => {
    configure({ brand: TEST_BRAND, languages: ['en', 'ar'] })
    await setLanguage('ar')
    let value = 'a'
    render(
      <SegmentedControl
        label="pick"
        value="a"
        onChange={(v) => (value = v)}
        options={[
          { value: 'a', label: 'A' },
          { value: 'b', label: 'B' },
        ]}
      />,
    )
    screen.getByRole('radio', { name: 'A' }).focus()
    await userEvent.keyboard('{ArrowLeft}')
    expect(value).toBe('b')
  })
})
