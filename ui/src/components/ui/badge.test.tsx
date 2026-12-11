import { readFileSync } from 'node:fs'
import { render } from '@testing-library/react'
import axe from 'axe-core'
import { describe, expect, it } from 'vitest'
import { Badge } from './controls'

// jsdom has no layout, so axe cannot measure colour-contrast here: the ratio is computed from the design tokens instead
// (the same WCAG formula axe uses), for the Badge text over --fill over every surface a field can sit on.
// Vitest runs from the repo root.
const tokens = readFileSync('ui/src/styles/tokens.css', 'utf8')

type RGB = [number, number, number]

function block(selector: string): string {
  const start = tokens.indexOf(selector)
  return tokens.slice(start, tokens.indexOf('\n}', start))
}

function token(css: string, name: string): { rgb: RGB; a: number } {
  const m = new RegExp(`--${name}:\\s*([^;]+);`).exec(css)
  if (!m?.[1]) throw new Error(`token --${name} not found`)
  const v = m[1].trim()
  const hex = /^#([0-9a-f]{6})$/i.exec(v)
  if (hex?.[1]) {
    const n = parseInt(hex[1], 16)
    return { rgb: [(n >> 16) & 255, (n >> 8) & 255, n & 255], a: 1 }
  }
  const rgba = /^rgba?\(([^)]+)\)$/.exec(v)
  if (!rgba?.[1]) throw new Error(`token --${name}: unsupported value ${v}`)
  const p = rgba[1].split(',').map(Number)
  return { rgb: [p[0] ?? 0, p[1] ?? 0, p[2] ?? 0], a: p[3] ?? 1 }
}

const over = (fg: { rgb: RGB; a: number }, bg: RGB): RGB => [
  fg.rgb[0] * fg.a + bg[0] * (1 - fg.a),
  fg.rgb[1] * fg.a + bg[1] * (1 - fg.a),
  fg.rgb[2] * fg.a + bg[2] * (1 - fg.a),
]

function luminance([r, g, b]: RGB): number {
  const f = (v: number) => (v / 255 <= 0.03928 ? v / 255 / 12.92 : (((v / 255) + 0.055) / 1.055) ** 2.4)
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)
}

function ratio(a: RGB, b: RGB): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number]
  return (hi + 0.05) / (lo + 0.05)
}

describe('Badge', () => {
  it('has no axe violations other than contrast (measured separately below)', async () => {
    const { container } = render(<Badge>optional</Badge>)
    const res = await axe.run(container, { rules: { 'color-contrast': { enabled: false } } })
    expect(res.violations).toEqual([])
  })

  it('uses its own text token', () => {
    const { getByText } = render(<Badge>optional</Badge>)
    expect(getByText('optional')).toHaveClass('text-badge-text')
  })

  const themes = [
    { name: 'dark', css: block(":root,\n[data-theme='dark']") },
    { name: 'light', css: block("[data-theme='light']") },
  ]
  for (const { name, css } of themes) {
    for (const surface of ['bg', 'surface-1', 'surface-2', 'sheet', 'sheet-card']) {
      it(`reaches 4.5:1 in the ${name} theme on --${surface}`, () => {
        const base = token(css, surface).rgb
        const fill = over(token(css, 'fill'), base)
        expect(ratio(token(css, 'badge-text').rgb, fill)).toBeGreaterThanOrEqual(4.5)
      })
    }
  }
})
