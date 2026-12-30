// @vitest-environment node
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const root = join(dirname(fileURLToPath(import.meta.url)), '../..');

/** The first word of each command in a workflow's `run:` scripts. */
function commands(yaml: string): string[] {
  const found: string[] = [];
  let block = -1;
  for (const line of yaml.split('\n')) {
    if (line.trimStart().startsWith('#')) continue;
    const run = /^ *(?:- )?run: *(.*)$/.exec(line);
    let script = '';
    if (run) {
      block = /^[|>]/.test(run[1] ?? '') ? line.indexOf('run:') : -1;
      if (block < 0) script = run[1] ?? '';
    } else if (block >= 0 && (line.trim() === '' || line.length - line.trimStart().length > block)) {
      script = line;
    } else {
      block = -1;
    }
    for (const command of script.split(/&&|\|\||;|\||\$\(/)) {
      const words = command.trim().split(/\s+/);
      const first = words.find((word) => !/^(if|then|else|!|sudo|exec|time|env|\w+=.*)$/.test(word));
      if (first) found.push(first.replaceAll('"', '').replace(/^\.\//, ''));
    }
  }
  return found;
}

/** The text of one job of release.yml. */
function job(name: string): string {
  const workflow = readFileSync(join(root, '.github/workflows/release.yml'), 'utf8');
  const start = workflow.indexOf(`\n  ${name}:\n`);
  expect(start, name).toBeGreaterThan(-1);
  const rest = workflow.slice(start + 1);
  const next = rest.slice(1).search(/\n  [a-z0-9-]+:\n/);
  return next < 0 ? rest : rest.slice(0, next + 1);
}

describe('the web vault between the jobs of release.yml', () => {
  it('is compared with what the finished image serves, when it is signed', () => {
    const smoke = job('smoke');
    expect(smoke).toContain('needs: [plan, image, web-sign]');
    expect(smoke).toContain("needs.web-sign.outputs.signed == 'true'");
    expect(smoke).toContain('check web-manifest.json "$MANIFEST_SHA256"');
    expect(smoke).toContain('check web-manifest.sig.json "$SIGNATURE_SHA256"');
  });

  it('stops the run when web-dist built none', () => {
    expect(job('web-dist')).toMatch(/\[ ! -f web-dist\/index\.html \]; then\n.*\n +exit 1\n/);
  });

  it.each(['web-sign', 'build', 'fips', 'binaries-native', 'assets'])('%s checks its SHA-256 before using it', (name) => {
    const text = job(name);
    expect(text).toContain('WEB_DIST_SHA256: ${{ needs.web-dist.outputs.sha256 }}');
    expect(text).toContain('.github/scripts/unpack-web.sh');
    // Downloaded beside, never into the folder that is built from: the script puts it there
    const downloads = text.match(/download-artifact@.*\n(?: +if:.*\n)? +with:\n +name: web-(?:dist|signature)\n +path: .*/g);
    expect(downloads?.every((step) => step.endsWith('web-in'))).toBe(true);
    if (name !== 'web-sign') expect(text).toContain('SIGNATURE_SHA256: ${{ needs.web-sign.outputs.sha256 }}');
  });

  it('is read from standard input by name, not from the default archive of the runner’s tar', () => {
    const script = readFileSync(join(root, '.github/scripts/unpack-web.sh'), 'utf8');
    expect(script).toContain('tar -xf - -C "$to" < "$from/web-dist.tar"');
  });

  it.skipIf(process.platform === 'win32')('is unpacked only when both files are the ones made', () => {
    const work = mkdtempSync(join(tmpdir(), 'kemlock-unpack-web-'));
    try {
      const downloads = join(work, 'in');
      mkdirSync(join(work, 'dist'));
      mkdirSync(downloads);
      writeFileSync(join(work, 'dist', 'index.html'), 'the vault');
      execFileSync('tar', ['-C', join(work, 'dist'), '-cf', join(downloads, 'web-dist.tar'), '.']);
      writeFileSync(join(downloads, 'web-manifest.sig.json'), '{}');
      const sum = (name: string) => createHash('sha256').update(readFileSync(join(downloads, name))).digest('hex');
      const unpack = (to: string, dist: string, signature: string) =>
        spawnSync('bash', [join(root, '.github/scripts/unpack-web.sh'), downloads, join(work, to)], {
          env: { PATH: process.env.PATH ?? '', WEB_DIST_SHA256: dist, SIGNATURE_SHA256: signature },
        }).status;
      const dist = sum('web-dist.tar');
      const signature = sum('web-manifest.sig.json');

      expect(unpack('signed', dist, signature)).toBe(0);
      expect(readdirSync(join(work, 'signed')).sort()).toEqual(['index.html', 'web-manifest.sig.json']);
      expect(unpack('unsigned', dist, '')).toBe(0);
      expect(readdirSync(join(work, 'unsigned'))).toEqual(['index.html']);
      expect(unpack('other', '0'.repeat(64), signature)).not.toBe(0);
      expect(existsSync(join(work, 'other'))).toBe(false);
      expect(unpack('forged', dist, '0'.repeat(64))).not.toBe(0);
      expect(existsSync(join(work, 'forged', 'web-manifest.sig.json'))).toBe(false);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});

describe('the registry mirrors in release.yml', () => {
  const workflow = readFileSync(join(root, '.github/workflows/release.yml'), 'utf8');
  const mirrors = job('publish-mirrors');

  it('run for a version tag only, in the environment that holds their tokens', () => {
    expect(mirrors).toContain("needs.plan.outputs.is_tag == 'true'");
    expect(mirrors).toMatch(/\n {4}environment: registry-mirrors\n/);
  });

  it('are the only job that reads those tokens', () => {
    const uses = (text: string) => text.match(/secrets\.(?:DOCKERHUB|QUAY)_\w+/g) ?? [];
    expect(uses(mirrors).sort()).toEqual([
      'secrets.DOCKERHUB_TOKEN',
      'secrets.DOCKERHUB_USERNAME',
      'secrets.QUAY_TOKEN',
      'secrets.QUAY_USERNAME',
    ]);
    expect(uses(workflow)).toHaveLength(4);
  });
});

describe('the scripts the workflows run by their path', () => {
  it('are executable in the repository', () => {
    const modes = new Map(
      execFileSync('git', ['ls-files', '-s'], { cwd: root, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 })
        .trim()
        .split('\n')
        .map((line) => [line.split('\t')[1] ?? '', line.split(' ')[0] ?? '']),
    );
    const workflows = join(root, '.github');
    const run = new Set(
      readdirSync(workflows, { recursive: true, encoding: 'utf8' })
        .filter((name) => name.endsWith('.yml'))
        .flatMap((name) => commands(readFileSync(join(workflows, name), 'utf8')))
        // A list in a run block can start a line with any file's name: scripts only
        .filter((command) => modes.has(command) && /\.(sh|py|mjs)$/.test(command)),
    );
    expect([...run]).toEqual(expect.arrayContaining(['.github/scripts/unpack-web.sh', 'perf/run.sh']));
    expect([...run].filter((path) => modes.get(path) !== '100755')).toEqual([]);
  });
});

describe('tools/repo-settings.sh', () => {
  it.skipIf(process.platform === 'win32')('names the other refs an environment for version tags already lets in', () => {
    const work = mkdtempSync(join(tmpdir(), 'kemlock-repo-settings-'));
    try {
      // gh, answering what the environment's part asks and nothing else
      writeFileSync(
        join(work, 'gh'),
        `#!/usr/bin/env bash
case "$*" in
  *--input*) cat >/dev/null ;;
  *environments/web-signing/deployment-branch-policies*--jq*) printf 'branch main\\ntag v*\\ntag [0-9]*\\ntag *\\n' ;;
  *environments/web-signing*--jq*) echo '[{"type":"User","id":1}]' ;;
  *environments/registry-mirrors/deployment-branch-policies*--jq*) printf 'branch dev\\ntag v*\\n' ;;
esac
`,
      );
      chmodSync(join(work, 'gh'), 0o755);
      const result = spawnSync('bash', [join(root, 'tools/repo-settings.sh')], {
        encoding: 'utf8',
        env: { PATH: `${work}:${process.env.PATH ?? ''}` },
      });
      expect(result.status, result.stdout + result.stderr).toBe(0);
      expect(result.stderr).toContain('can also be used by branch main');
      expect(result.stderr).toContain('can also be used by tag *');
      expect(result.stderr).toContain('the registry-mirrors environment can also be used by branch dev');
      expect(result.stderr).not.toContain('by tag v*');
      expect(result.stderr).not.toContain('by tag [0-9]*');
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});
