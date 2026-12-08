import { useTranslation } from 'react-i18next'
import { Page } from '../../components/page'
import { CheckList } from '../../components/ui/controls'
import { Section } from '../../components/ui/list'
import { enabledLanguages, setLanguage, useLang } from '../../i18n'
import { languageInfo } from '../../i18n/languages'
import { setThemePref, useThemePref, type ThemePref } from '../../lib/theme'
import type { Lang } from '../../lib/types'

// Язык and Оформление: checkmarked lists that apply at once and stay in this browser.

/** LanguageName is a language's own name, marked with that language and its direction (Arabic in a left-to-right page). */
export function LanguageName({ lang }: { lang: Lang }) {
  const info = languageInfo(lang)
  return (
    <span lang={info.code} dir={info.dir}>
      {info.name}
    </span>
  )
}

/** LanguagePage lists the application's languages (configure({ languages })) by their own names. */
export function LanguagePage() {
  const { t } = useTranslation()
  const lang = useLang()
  return (
    <Page title={t('language.title')} back={{ to: '/account', label: t('tab.account') }}>
      <Section footer={t('language.footer')}>
        <CheckList<Lang>
          label={t('language.title')}
          options={enabledLanguages().map((code) => ({ value: code, label: <LanguageName lang={code} /> }))}
          selected={[lang]}
          onToggle={(code) => void setLanguage(code)}
        />
      </Section>
    </Page>
  )
}

export function AppearancePage() {
  const { t } = useTranslation()
  const pref = useThemePref()
  return (
    <Page title={t('appearance.title')} back={{ to: '/account', label: t('tab.account') }}>
      <Section>
        <CheckList<ThemePref>
          label={t('appearance.title')}
          options={[
            { value: 'dark', label: t('appearance.dark') },
            { value: 'light', label: t('appearance.light') },
            { value: 'system', label: t('appearance.system') },
          ]}
          selected={[pref]}
          onToggle={setThemePref}
        />
      </Section>
    </Page>
  )
}
