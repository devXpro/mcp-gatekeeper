import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { AppProvider } from '../../app/GatekeeperApp'
import { tileColor } from '../../lib/tiles'
import { Avatar } from './tile'

// An Avatar is drawn in the application's colour of the person (`usePersonColor`, a multi-module hub: its people
// palette), else in the tile colour picked from the id, as before the option.

const ID = 'per_alice1111111111'
const span = (c: HTMLElement) => c.querySelector('span') as HTMLSpanElement

describe('Avatar', () => {
  it('without an application keeps the tile colour of the id', () => {
    const { container } = render(<Avatar id={ID} name="Alice Example" />)
    expect(span(container)).toHaveTextContent('AE')
    expect(span(container).className).toContain(`bg-tile-${tileColor(ID)}`)
    expect(span(container).style.getPropertyValue('--avatar-light')).toBe('')
  })

  it('without the option keeps the tile colour of the id', () => {
    const { container } = render(
      <AppProvider>
        <Avatar id={ID} name="Alice" />
      </AppProvider>,
    )
    expect(span(container).className).toContain(`bg-tile-${tileColor(ID)}`)
  })

  it("draws the application's colour, light and dark, where it has one", () => {
    const colors: Record<string, { light: string; dark: string }> = { [ID]: { light: '#7a3cc2', dark: '#a97de0' } }
    const usePersonColor = () => (id: string) => colors[id]
    const { container } = render(
      <AppProvider usePersonColor={usePersonColor}>
        <Avatar id={ID} name="Alice" />
        <Avatar id="per_other1111111111" name="Bob" />
      </AppProvider>,
    )
    const [alice, bob] = container.querySelectorAll('span')
    expect(alice?.style.getPropertyValue('--avatar-light')).toBe('#7a3cc2')
    expect(alice?.style.getPropertyValue('--avatar-dark')).toBe('#a97de0')
    expect(alice?.className).toContain('bg-[var(--avatar-light)]')
    expect(alice?.className).toContain('dark:bg-[var(--avatar-dark)]')
    expect(alice?.className).not.toContain('bg-tile-')
    // Someone the application has no colour for keeps the tile colour.
    expect(bob?.className).toContain(`bg-tile-${tileColor('per_other1111111111')}`)
    expect(bob?.style.getPropertyValue('--avatar-light')).toBe('')
  })
})
