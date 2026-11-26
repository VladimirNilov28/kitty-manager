// Generates THIRD_PARTY_NOTICES.md: the license and copyright notices of the third-party packages whose
// code ships to users, either in the container image (server runtime) or inside the browser bundle.
//
//   bun scripts/third-party-notices.ts            write THIRD_PARTY_NOTICES.md
//   bun scripts/third-party-notices.ts --check    fail if the file is out of date (used by tests)
//
// Roots: the production `dependencies` (server image) plus the libraries Vite bundles into the browser
// app (package.json devDependencies that are imported by src/client). The closure follows
// `dependencies` and `optionalDependencies` only. Development tooling (Vite, Playwright, drizzle-kit,
// TypeScript, ...) is not distributed and is not listed.

import { existsSync, readdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

const ROOT = join(import.meta.dir, '..')
const OUT = join(ROOT, 'THIRD_PARTY_NOTICES.md')

/** Libraries bundled into the browser app by Vite (they are devDependencies because the server image does not need them). */
const CLIENT_ROOTS = ['@lucide/svelte', 'bits-ui', 'svelte', 'svelte-sonner', 'libsodium-wrappers-sumo']

interface Pkg {
  name: string
  version: string
  license: string
  dir: string
  where: Set<'server image' | 'browser bundle'>
}

const readJson = (path: string) => JSON.parse(readFileSync(path, 'utf8')) as Record<string, any>

function locate(name: string, fromDir: string): string | null {
  let dir = fromDir
  for (;;) {
    const candidate = join(dir, 'node_modules', name)
    if (existsSync(join(candidate, 'package.json'))) return realpathSync(candidate)
    const parent = dirname(dir)
    if (parent === dir) return null
    dir = parent
  }
}

function licenseOf(json: Record<string, any>): string {
  const l = json.license ?? json.licenses
  if (typeof l === 'string') return l
  if (l && typeof l === 'object' && !Array.isArray(l) && typeof l.type === 'string') return l.type
  if (Array.isArray(l)) return l.map((x) => x?.type ?? '?').join(' OR ')
  return 'UNKNOWN'
}

function collect(): Pkg[] {
  const rootJson = readJson(join(ROOT, 'package.json'))
  const found = new Map<string, Pkg>()
  const visit = (name: string, fromDir: string, where: 'server image' | 'browser bundle') => {
    const dir = locate(name, fromDir)
    if (!dir) {
      // Optional platform binaries and similar may be absent on this machine; a missing REQUIRED
      // package would already have failed `bun install`.
      return
    }
    const json = readJson(join(dir, 'package.json'))
    const key = `${json.name}@${json.version}`
    let pkg = found.get(key)
    if (pkg) {
      if (pkg.where.has(where)) return
      pkg.where.add(where)
    } else {
      pkg = { name: json.name, version: json.version, license: licenseOf(json), dir, where: new Set([where]) }
      found.set(key, pkg)
    }
    for (const dep of Object.keys({ ...json.dependencies, ...json.optionalDependencies })) visit(dep, dir, where)
  }
  for (const name of Object.keys(rootJson.dependencies ?? {})) visit(name, ROOT, 'server image')
  for (const name of CLIENT_ROOTS) visit(name, ROOT, 'browser bundle')
  // Type-only packages that Bun installs as optional peers are removed from the image and are not code.
  for (const [key, pkg] of found) if (['typescript', 'bun-types'].includes(pkg.name) || pkg.name.startsWith('@types/')) found.delete(key)
  return [...found.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))
}

function licenseText(dir: string): { file: string; text: string } | null {
  const names = readdirSync(dir).filter((f) => /^(licen[cs]e|copying|notice)(\.|$|-)/i.test(f))
  names.sort((a, b) => Number(/notice/i.test(a)) - Number(/notice/i.test(b)) || a.localeCompare(b))
  const files = names.filter((f) => !/notice/i.test(f))
  const pick = files[0] ?? names[0]
  if (!pick) return null
  const text = readFileSync(join(dir, pick), 'utf8').replace(/\r\n/g, '\n').trim()
  return { file: pick, text }
}

const authorOf = (json: Record<string, any>): string => {
  const a = json.author
  const name = typeof a === 'string' ? a : (a?.name ?? '')
  return String(name).replace(/\s*[<(].*$/, '').trim()
}

/** Standard texts for packages that declare an SPDX id but ship no license file. */
const STANDARD: Record<string, (holder: string) => string> = {
  MIT: (h) => `MIT License

Copyright (c) ${h}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.`,
  Unlicense: () => `This is free and unencumbered software released into the public domain.

Anyone is free to copy, modify, publish, use, compile, sell, or
distribute this software, either in source code form or as a compiled
binary, for any purpose, commercial or non-commercial, and by any
means.

In jurisdictions that recognize copyright laws, the author or authors
of this software dedicate any and all copyright interest in the
software to the public domain. We make this dedication for the benefit
of the public at large and to the detriment of our heirs and
successors. We intend this dedication to be an overt act of
relinquishment in perpetuity of all present and future rights to this
software under copyright law.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR ANY CLAIM, DAMAGES OR
OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
OTHER DEALINGS IN THE SOFTWARE.

For more information, please refer to <https://unlicense.org>`,
}

export function render(): { markdown: string; missing: string[] } {
  const pkgs = collect()
  const missing: string[] = []
  for (const p of pkgs) {
    const found = p.license === 'UNKNOWN' ? licenseText(p.dir) : null
    if (found) {
      const guess = /^MIT License/i.test(found.text) ? 'MIT' : /Apache License/.test(found.text) ? 'Apache-2.0' : 'UNKNOWN'
      if (guess !== 'UNKNOWN') p.license = `${guess} (from its LICENSE file)`
    }
  }
  const lines: string[] = [
    '# Third-party notices',
    '',
    'Kitty Manager itself is licensed under the PolyForm Strict License 1.0.0 (see `LICENSE`). The software',
    'below is **not** covered by that license: each package is provided under its own license, reproduced here',
    'as required by those licenses. It ships either in the container image (server runtime) or inside the',
    'JavaScript bundle served to browsers. This file is generated by `bun scripts/third-party-notices.ts` from the',
    'installed packages and is checked by `tests/license.test.ts`; do not edit it by hand.',
    '',
    'Not listed because they are not distributed in the application: development and build tooling',
    '(Vite, Playwright, TypeScript, drizzle-kit and similar). The Telegram Mini App SDK is loaded by the browser',
    'from telegram.org at run time and is not distributed by this project. The container image also contains the',
    'Bun runtime and Debian packages from the base image `oven/bun:1.4.5-slim`; their own license files remain in',
    'the image (`/usr/share/doc/*/copyright`) and Bun\'s licensing is described at https://bun.sh/docs/project/licensing.',
    '',
    '## Summary',
    '',
    '| Package | Version | License | Shipped in |',
    '| --- | --- | --- | --- |',
  ]
  for (const p of pkgs) lines.push(`| ${p.name} | ${p.version} | ${p.license} | ${[...p.where].sort().join(', ')} |`)
  lines.push('', '## License texts', '')
  const apache = pkgs.map((q) => licenseText(q.dir)).find((t) => t && /Apache License/.test(t.text) && /Version 2\.0/.test(t.text) && /END OF TERMS AND CONDITIONS/.test(t.text))
  for (const p of pkgs) {
    const found = licenseText(p.dir)
    const json = readJson(join(p.dir, 'package.json'))
    if (found && p.license === 'UNKNOWN') {
      const guess = /^MIT License/i.test(found.text) ? 'MIT' : /Apache License/.test(found.text) ? 'Apache-2.0' : 'UNKNOWN'
      p.license = guess === 'UNKNOWN' ? guess : `${guess} (from its LICENSE file)`
    }
    lines.push(`### ${p.name} ${p.version}`, '', `License: ${p.license}`, '')
    if (found) {
      lines.push('```text', found.text.replace(/```/g, "'''"), '```', '')
    } else if (STANDARD[p.license] && (p.license !== 'MIT' || authorOf(json))) {
      lines.push('_The package ships no license file; this is the standard text for its declared license, with the author named in its package.json._', '', '```text', STANDARD[p.license]!(authorOf(json)), '```', '')
    } else if (p.license === 'Apache-2.0' && apache) {
      lines.push(`_The package ships no license file; it declares Apache-2.0 and names "${authorOf(json) || 'its authors'}" as author. The standard Apache License 2.0 text follows (the copy shipped by another Apache-2.0 package here)._`, '', '```text', apache.text, '```', '')
    } else {
      missing.push(`${p.name}@${p.version} (${p.license})`)
      lines.push(`_The package ships no license file; it declares the SPDX identifier ${p.license} in its package.json._`, '')
    }
  }
  return { markdown: lines.join('\n').replace(/[ \t]+$/gm, ''), missing }
}

if (import.meta.main) {
  const { markdown, missing } = render()
  if (missing.length > 0) console.warn(`packages without a license file (review by hand):\n  ${missing.join('\n  ')}`)
  if (Bun.argv.includes('--check')) {
    const current = existsSync(OUT) ? readFileSync(OUT, 'utf8').replace(/\r\n/g, '\n') : ''
    if (current.trimEnd() !== markdown.trimEnd()) {
      console.error('THIRD_PARTY_NOTICES.md is out of date: run `bun scripts/third-party-notices.ts`')
      process.exit(1)
    }
    console.log('THIRD_PARTY_NOTICES.md is up to date')
  } else {
    writeFileSync(OUT, markdown.trimEnd() + '\n')
    console.log(`wrote THIRD_PARTY_NOTICES.md`)
  }
}
