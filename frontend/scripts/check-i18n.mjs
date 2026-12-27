#!/usr/bin/env node
// Fails when the English dictionary is incomplete/duplicated/mismatched, or when
// Arabic UI text appears outside the dictionary (unescaped by t()).
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const srcDir = join(root, 'src')
const i18nPath = join(srcDir, 'i18n.ts')
const ARABIC = /[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF]/
const PLACEHOLDER = /\{(\w+)\}/g

const errors = []

function extractEnDict(source) {
  const marker = 'const EN: Record<string, string> = {'
  const at = source.indexOf(marker)
  if (at === -1) throw new Error('EN dictionary not found in i18n.ts')
  let i = at + marker.length - 1 // at '{'
  let depth = 0
  const strings = []
  while (i < source.length) {
    const ch = source[i]
    const next = source[i + 1]
    if (ch === '/' && next === '/') {
      while (i < source.length && source[i] !== '\n') i++
      continue
    }
    if (ch === '/' && next === '*') {
      i += 2
      while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) i++
      i += 2
      continue
    }
    if (ch === "'" || ch === '"') {
      const quote = ch
      let out = ''
      i++
      while (i < source.length && source[i] !== quote) {
        if (source[i] === '\\') {
          const esc = source[i + 1]
          out += esc === 'n' ? '\n' : esc === 't' ? '\t' : esc === 'r' ? '\r' : esc
          i += 2
        } else {
          out += source[i]
          i++
        }
      }
      i++ // closing quote
      strings.push(out)
      continue
    }
    if (ch === '{') depth++
    if (ch === '}') {
      depth--
      if (depth === 0) break
    }
    i++
  }
  if (strings.length % 2 !== 0) throw new Error('Malformed EN dictionary (odd number of strings)')
  const pairs = []
  for (let k = 0; k < strings.length; k += 2) pairs.push([strings[k], strings[k + 1]])
  return pairs
}

const i18nSource = readFileSync(i18nPath, 'utf8')
let pairs
try {
  pairs = extractEnDict(i18nSource)
} catch (err) {
  console.error(`check-i18n: ${err.message}`)
  process.exit(1)
}

const dict = new Map()
for (const [key, value] of pairs) {
  if (dict.has(key)) errors.push(`duplicate key in EN: ${JSON.stringify(key)}`)
  dict.set(key, value)
  if (!value.trim()) errors.push(`empty English value for: ${JSON.stringify(key)}`)
  if (ARABIC.test(value)) errors.push(`English value still contains Arabic for: ${JSON.stringify(key)}`)
  const keyVars = new Set([...key.matchAll(PLACEHOLDER)].map((m) => m[1]))
  const valVars = new Set([...value.matchAll(PLACEHOLDER)].map((m) => m[1]))
  for (const v of keyVars) if (!valVars.has(v)) errors.push(`placeholder {${v}} missing in English for: ${JSON.stringify(key)}`)
  for (const v of valVars) if (!keyVars.has(v)) errors.push(`extra placeholder {${v}} in English for: ${JSON.stringify(key)}`)
}

// Keys held in i18n constants must exist in the dictionary (when they contain Arabic).
function checkConst(name) {
  const re = new RegExp(`export const ${name}\\b[\\s\\S]*?(?=\\nexport |\\nfunction |\\nlet )`)
  const m = i18nSource.match(re)
  if (!m) {
    errors.push(`expected constant ${name} in i18n.ts`)
    return
  }
  const quoted = [...m[0].matchAll(/'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"/g)].map((x) => (x[1] ?? x[2]).replace(/\\(.)/g, '$1'))
  for (const value of quoted) {
    if (ARABIC.test(value) && !dict.has(value)) errors.push(`${name} value missing from EN: ${JSON.stringify(value)}`)
  }
}
for (const name of ['APP_NAME_KEY', 'SEVERITY_KEYS', 'SOURCE_KEYS', 'FP_KEYS', 'COMMANDS_NOTE']) checkConst(name)

function walk(dir) {
  const files = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    if (statSync(full).isDirectory()) files.push(...walk(full))
    else if (/\.(ts|tsx)$/.test(entry) && full !== i18nPath) files.push(full)
  }
  return files
}

for (const file of walk(srcDir)) {
  const text = readFileSync(file, 'utf8')
  let stripped = text
  for (const key of dict.keys()) {
    stripped = stripped.split(`'${key}'`).join("''")
    stripped = stripped.split(`"${key}"`).join('""')
  }
  const lines = stripped.split('\n')
  const hits = []
  lines.forEach((line, idx) => {
    if (!ARABIC.test(line)) return
    // Strip // line comments and check the remaining code separately from comments.
    const code = line.replace(/\/\/.*$/, '')
    if (ARABIC.test(code)) hits.push(`${relative(srcDir, file)}:${idx + 1}: ${line.trim().slice(0, 120)}`)
  })
  for (const hit of hits) errors.push(`Arabic text outside dictionary: ${hit}`)
}

if (errors.length) {
  console.error(`check-i18n: ${errors.length} problem(s)`)
  for (const err of errors) console.error(` - ${err}`)
  process.exit(1)
}
console.log(`check-i18n: OK (${dict.size} keys)`)
