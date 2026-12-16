#!/usr/bin/env node
import assert from 'node:assert/strict'
import { writeFile } from 'node:fs/promises'
import { measure } from './reference.mjs'

// Only the temporary fixture created by run.mjs is eligible. The site passed
// to check cannot supply or change the runner's destination.
const origin = process.env.BOTRANGE_FIXTURE_ORIGIN
assert.match(origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/)
assert.equal(process.env.BOTRANGE_CHECK_ORIGIN, origin)
const evidence = await measure((path, init) => fetch(origin + path, { ...init, redirect: 'manual' }))
evidence.source.origin = origin
const data = JSON.stringify(evidence, null, 2) + '\n'
await writeFile(process.env.BOTRANGE_FIXTURE_INPUT, data, { mode: 0o600, flag: 'wx' })
process.stdout.write(data)
