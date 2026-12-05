// Checks the public API against its own declarations.
//
// Every package entry point ships an index.d.ts next to its index.mjs. A
// value the types promise but the module does not export breaks consumers at
// runtime; a value the module exports but the types omit is invisible to them.
// Either is drift — a rename done in one file and not the other — so both
// directions fail here. The entry points are imported by package name, the
// way a consumer would, so the `exports` map in package.json is checked too.

import {readFileSync} from 'node:fs'
import {dirname, join} from 'node:path'
import {fileURLToPath} from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))

// Value (not type) exports named by a .d.ts file.
const declaredValues = source => {
  const names = new Set()
  const declaration = /^export\s+(?:declare\s+)?(?:const|let|var|function|class|enum)\s+([A-Za-z_$][\w$]*)/gm
  for (const [, name] of source.matchAll(declaration)) names.add(name)
  for (const [, list] of source.matchAll(/^export\s+(?!type\b)\{([^}]*)\}/gm)) {
    for (const item of list.split(',')) {
      const spec = item.trim()
      if (!spec || spec.startsWith('type ')) continue
      names.add(spec.split(/\s+as\s+/).pop().trim())
    }
  }
  return names
}

let failures = 0
for (const [subpath, target] of Object.entries(pkg.exports)) {
  if (typeof target !== 'object' || !target.types) continue
  const specifier = subpath === '.' ? pkg.name : `${pkg.name}/${subpath.slice(2)}`
  const declared = declaredValues(readFileSync(join(root, target.types), 'utf8'))
  const actual = new Set(Object.keys(await import(specifier)).filter(name => name !== 'default'))

  const missing = [...declared].filter(name => !actual.has(name))
  const undeclared = [...actual].filter(name => !declared.has(name))
  if (!declared.size) {
    failures++
    console.log(`FAIL ${specifier}: ${target.types} declares no values`)
  } else if (missing.length || undeclared.length) {
    failures++
    console.log(`FAIL ${specifier}`)
    if (missing.length) console.log(`  declared in ${target.types} but not exported: ${missing.join(', ')}`)
    if (undeclared.length) console.log(`  exported but not declared in ${target.types}: ${undeclared.join(', ')}`)
  } else {
    console.log(`ok   ${specifier} (${declared.size} exports)`)
  }
}

console.log(failures === 0 ? '\npublic exports match their declarations' : `\n${failures} entry point(s) drifted`)
process.exit(failures === 0 ? 0 : 1)
