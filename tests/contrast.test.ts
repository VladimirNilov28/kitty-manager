import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'

// Verifies the WCAG contrast claims made by src/client/styles/tokens.css by parsing the file.
const css = readFileSync('src/client/styles/tokens.css', 'utf-8')

function block(selector: string): Record<string, string> {
  const start = css.indexOf(selector + ' {')
  const body = css.slice(start, css.indexOf('\n}', start))
  const vars: Record<string, string> = {}
  for (const match of body.matchAll(/--([\w-]+):\s*([^;]+);/g)) vars[match[1]!] = match[2]!.trim()
  return vars
}

const light = block(':root')
const dark = { ...light, ...block(":root[data-theme='dark']") }

function resolve(theme: Record<string, string>, name: string): string {
  const value = theme[name]!
  const ref = /^var\(--([\w-]+)\)$/.exec(value)
  return ref ? resolve(theme, ref[1]!) : value
}

function luminance(hex: string): number {
  const channels = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
  const [r, g, b] = channels.map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)) as [number, number, number]
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number]
  return (hi + 0.05) / (lo + 0.05)
}

// [foreground, background, minimum ratio]: 4.5 for text, 3 for UI boundaries and large text.
const PAIRS: [string, string, number][] = [
  ['text', 'bg', 4.5],
  ['text', 'surface', 4.5],
  ['text', 'surface-2', 4.5],
  ['text-muted', 'bg', 4.5],
  ['text-muted', 'surface', 4.5],
  ['text-muted', 'surface-2', 4.5],
  ['accent-strong', 'bg', 4.5],
  ['accent-strong', 'surface', 4.5],
  ['accent-strong', 'surface-2', 3], // fills and borders only; text uses accent-text
  ['accent-text', 'bg', 4.5],
  ['accent-text', 'surface', 4.5],
  ['accent-text', 'surface-2', 4.5],
  ['on-primary', 'primary', 4.5],
  ['on-primary', 'primary-hover', 4.5],
  ['danger', 'bg', 4.5],
  ['danger', 'surface', 4.5],
  ['danger', 'danger-bg', 4.5],
  ['warning', 'warning-bg', 4.5],
  ['success', 'success-bg', 4.5],
  ['input-border', 'surface', 3],
  ['input-border', 'bg', 3],
  ['focus', 'bg', 3],
  ['focus', 'surface', 3],
]

for (const [name, theme] of [
  ['light', light],
  ['dark', dark],
] as const) {
  describe(`${name} theme contrast`, () => {
    for (const [fg, bg, min] of PAIRS) {
      test(`${fg} on ${bg} >= ${min}:1`, () => {
        expect(contrast(resolve(theme, fg), resolve(theme, bg))).toBeGreaterThanOrEqual(min)
      })
    }
  })
}

test('brand palette is preserved', () => {
  expect(light['km-primary']).toBe('#f5b8cc')
  expect(light['km-accent']).toBe('#d98ca7')
  expect(light['km-secondary']).toBe('#fce4ec')
  expect([light.bg, light.surface, light.text, light.border, light['accent-strong']]).toEqual(['#fff7fa', '#ffffff', '#49343d', '#f1d1dd', '#a65374'])
  expect([dark.bg, dark.surface, dark.text, dark.border, dark['accent-strong']]).toEqual(['#20191e', '#30242b', '#fce7ef', '#59404c', '#f5b8cc'])
})
