import { describe, expect, test } from 'bun:test'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { render } from '../scripts/third-party-notices'

// Guards for the first public release: the project license is PolyForm Strict 1.0.0, used verbatim, and
// third-party notices are complete. The official text: https://polyformproject.org/licenses/strict/1.0.0
const root = join(import.meta.dir, '..')
const read = (file: string) => readFileSync(join(root, file), 'utf8').replace(/\r\n/g, '\n')

// SHA-256 of the official PolyForm-Strict-1.0.0.md (github.com/polyformproject/polyform-licenses, tag 1.0.0),
// whose text matches the page at polyformproject.org/licenses/strict/1.0.0.
const OFFICIAL_SHA256 = '9eb48619fbc193ab7bb327b090cfcc703000265b83e670f81f231d0b1c43c56e'

describe('project license', () => {
  test('LICENSE is the unmodified official PolyForm Strict License 1.0.0', () => {
    const text = read('LICENSE')
    expect(text.startsWith('# PolyForm Strict License 1.0.0\n')).toBe(true)
    expect(createHash('sha256').update(text).digest('hex')).toBe(OFFICIAL_SHA256)
  })

  test('package.json declares the SPDX identifier', () => {
    expect(JSON.parse(read('package.json')).license).toBe('PolyForm-Strict-1.0.0')
  })

  test('documentation describes the project as source-available and keeps no conflicting wording', () => {
    const readme = read('README.md')
    expect(readme).toContain('PolyForm Strict License 1.0.0')
    expect(readme).toContain('Source-available, not open source')
    expect(readme).toContain('img.shields.io/badge/license-PolyForm')
    for (const file of ['README.md', 'SECURITY.md', 'CHANGELOG.md', 'AGENTS.md', ...['deployment', 'ci-cd', 'operations', 'alpha-testing'].map((d) => `docs/${d}.md`)]) {
      const text = read(file)
      expect([file, /all rights reserved/i.test(text)]).toEqual([file, false])
      expect([file, /no license (has been )?chosen/i.test(text)]).toEqual([file, false])
      expect([file, /\bopen[- ]source (project|software|license)\b/i.test(text.replace(/\*{0,2}not\*{0,2} an open[- ]source license/gi, ''))]).toEqual([file, false])
    }
  })
})

describe('third-party notices', () => {
  test('THIRD_PARTY_NOTICES.md is up to date with the installed dependency closure', () => {
    expect(read('THIRD_PARTY_NOTICES.md').trimEnd()).toBe(render().markdown.trimEnd())
  })

  test('every distributed package is listed with its license, including the browser-bundle libraries', () => {
    const notices = read('THIRD_PARTY_NOTICES.md')
    for (const name of ['elysia', 'drizzle-orm', 'grammy', 'postgres', 'svelte', 'bits-ui', '@lucide/svelte', 'svelte-sonner', 'libsodium-wrappers-sumo']) {
      expect([name, notices.includes(`| ${name} |`)]).toEqual([name, true])
    }
    // development-only tooling is not distributed
    for (const name of ['@playwright/test', 'drizzle-kit', 'vite', 'svelte-check']) expect([name, notices.includes(`| ${name} |`)]).toEqual([name, false])
    expect(notices).not.toContain('UNKNOWN')
  })

  test('the image ships the license and the notices, also for browsers', () => {
    const dockerfile = read('Dockerfile')
    expect(dockerfile).toContain('COPY LICENSE THIRD_PARTY_NOTICES.md ./')
    expect(dockerfile).toContain('./dist/THIRD_PARTY_NOTICES.txt')
    expect(dockerfile).toContain('org.opencontainers.image.licenses="PolyForm-Strict-1.0.0"')
    const ignore = read('.dockerignore')
    expect(ignore).toContain('!LICENSE')
    expect(ignore).toContain('!THIRD_PARTY_NOTICES.md')
  })
})
