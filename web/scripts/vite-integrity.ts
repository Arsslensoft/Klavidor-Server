import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, posix } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Plugin } from 'vite';

export interface WebAssetDigest {
  sha256: string;
  sha384: string;
}

export interface WebAssetManifest {
  /** The format of this file. */
  version: 1;
  /** The release the web vault was built from, and its git commit (empty when the build was not told). */
  release: string;
  commit: string;
  files: Record<string, WebAssetDigest>;
}

function releaseVersion(): string {
  const path = join(dirname(fileURLToPath(import.meta.url)), '..', 'package.json');
  return (JSON.parse(readFileSync(path, 'utf8')) as { version: string }).version;
}

/** `KEMLOCK_GIT_COMMIT`, which the image and release builds set; anything but a full commit id is left out. */
function buildCommit(): string {
  const commit = process.env.KEMLOCK_GIT_COMMIT ?? '';
  return /^[0-9a-f]{40}$/.test(commit) ? commit : '';
}

function collectFiles(rootDir: string, relDir = ''): string[] {
  const out: string[] = [];
  const fullDir = relDir === '' ? rootDir : join(rootDir, relDir);
  for (const entry of readdirSync(fullDir)) {
    if (entry === 'web-manifest.json' || entry.endsWith('.br') || entry.endsWith('.gz')) continue;
    const relPath = relDir === '' ? entry : posix.join(relDir, entry);
    const st = statSync(join(rootDir, relPath));
    if (st.isDirectory()) {
      out.push(...collectFiles(rootDir, relPath));
    } else if (st.isFile()) {
      out.push(relPath);
    }
  }
  return out;
}

/**
 * Adds a Subresource Integrity hash to every script and stylesheet tag in the built index.html
 * (design: Security, "SRI") and writes `web-manifest.json` recording SHA-256 (hex) and SHA-384
 * (base64) digests of every built asset (`docs/resilience-spec.md`, Pillar 4.1).
 *
 * Vite writes the tags; this runs last, over the files as they are on disk. It must not hash the
 * bundle in `transformIndexHtml`: Vite still rewrites the entry chunk after that hook (it fills in
 * the preload dependency lists of the dynamic imports), so a hash taken there does not match the
 * bytes the server serves and the browser blocks the entry script.
 */
export function integrityPlugin(): Plugin {
  return {
    name: 'kemlock-integrity',
    apply: 'build',
    writeBundle: {
      order: 'post',
      handler(options) {
        const dir = options.dir;
        if (!dir) return;
        const indexPath = join(dir, 'index.html');
        let html: string;
        try {
          html = readFileSync(indexPath, 'utf8');
        } catch {
          return; // not an HTML build
        }
        const stamped = html.replace(/<(?:script|link)\b[^>]*>/gi, (tag) => {
          if (tag.includes(' integrity=')) return tag;
          const file = /\b(?:src|href)="\/?([^"]+)"/i.exec(tag)?.[1];
          if (!file?.startsWith('assets/')) return tag;
          const digest = createHash('sha384').update(readFileSync(join(dir, file))).digest('base64');
          return tag.replace(/\s*\/?>$/, (end) => ` integrity="sha384-${digest}"${end}`);
        });
        writeFileSync(indexPath, stamped);

        const files: Record<string, WebAssetDigest> = {};
        for (const relPath of collectFiles(dir).sort()) {
          const bytes = readFileSync(join(dir, relPath));
          files[relPath] = {
            sha256: createHash('sha256').update(bytes).digest('hex'),
            sha384: createHash('sha384').update(bytes).digest('base64'),
          };
        }
        const manifest: WebAssetManifest = {
          version: 1,
          release: releaseVersion(),
          commit: buildCommit(),
          files,
        };
        writeFileSync(join(dir, 'web-manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
      },
    },
  };
}
