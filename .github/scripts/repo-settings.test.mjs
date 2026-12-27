// What tools/repo-settings.sh sends that the auto-merge workflow counts on, sent to a stand-in for gh.
//   node --test .github/scripts/repo-settings.test.mjs
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { it } from 'node:test'
import { fileURLToPath } from 'node:url'

// Keeps what is sent to the workflow permissions and to each new ruleset, answers the rest with nothing
const GH = `#!/bin/sh
case "$*" in
  *actions/permissions/workflow*--input*) cat >"$SENT/permissions" ;;
  *"POST repos/o/r/rulesets "*) cat >"$SENT/ruleset-$$" ;;
  *--input*) cat >/dev/null ;;
esac
`

it(
  'lets Actions approve no pull request, and asks for a code owner of the last push on main',
  { skip: process.platform === 'win32' },
  () => {
    const sent = mkdtempSync(join(tmpdir(), 'repo-settings-'))
    try {
      writeFileSync(join(sent, 'gh'), GH, { mode: 0o755 })
      const script = fileURLToPath(new URL('../../tools/repo-settings.sh', import.meta.url))
      const env = { ...process.env, PATH: `${sent}${delimiter}${process.env.PATH}`, SENT: sent }
      const run = spawnSync('bash', [script, '--repo', 'o/r'], { env, input: '', encoding: 'utf8' })
      assert.equal(run.status, 0, run.stderr)

      const read = (file) => JSON.parse(readFileSync(join(sent, file), 'utf8'))
      assert.equal(read('permissions').can_approve_pull_request_reviews, false)
      const main = readdirSync(sent)
        .filter((file) => file.startsWith('ruleset-'))
        .map(read)
        .find((ruleset) => ruleset.name === 'main')
      const review = main.rules.find((rule) => rule.type === 'pull_request').parameters
      assert.equal(review.require_code_owner_review, true)
      assert.equal(review.require_last_push_approval, true)
      assert.equal(review.dismiss_stale_reviews_on_push, true)
    } finally {
      rmSync(sent, { recursive: true, force: true })
    }
  },
)
