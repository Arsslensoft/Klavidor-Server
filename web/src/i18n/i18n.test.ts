import { IntlMessageFormat } from 'intl-messageformat';
import { describe, expect, it } from 'vitest';
import { catalogues as loaded, messages as initial } from './index';
import accountWords from './en.account.json';
import adminWords from './en.admin.json';
import en from './en.json';
import rules from './en.rules.json';
import toolWords from './en.tools.json';
import './account';
import './admin';
import './tools';

// The catalogues a page loads for itself are checked with those every page has.
const catalogues = { ...loaded, account: accountWords, tools: toolWords, rules };
const messages: Record<string, string> = { ...initial, ...accountWords, ...toolWords, ...rules };

// The sources are read through Vite, not the file system, so the test does not depend on where the
// checkout is mounted or on what `import.meta.url` looks like in the test runner.
const sources = import.meta.glob(['../**/*.{ts,tsx}', '!../**/*.test.*'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

describe('messages', () => {
  const ids = Object.keys(messages);

  it('are all valid ICU', () => {
    for (const id of ids) {
      const text = messages[id] as string;
      expect(() => new IntlMessageFormat(text, 'en'), id).not.toThrow();
    }
  });

  it('cover every id the code uses', () => {
    const used = new Set<string>();
    // Every first segment of an id (`spaces`, `send`, ...) is a prefix whose uses must be defined.
    const prefixes = new Set(ids.map((id) => id.split('.')[0] as string));
    for (const code of Object.values(sources)) {
      const idPattern = new RegExp(String.raw`['"]((?:${[...prefixes].join('|')})(?:\.[A-Za-z0-9]+)+)['"]`, 'g');
      for (const match of code.matchAll(idPattern)) {
        used.add(match[1] as string);
      }
    }
    const missing = [...used].filter((id) => !(id in messages));
    expect(missing).toEqual([]);
  });

  it('of the admin console are used by the console alone, which is what loads them', () => {
    const early = Object.keys(adminWords);
    const elsewhere = Object.entries(sources)
      .filter(([file]) => !file.includes('/features/admin/') && !file.endsWith('/app/shells.tsx'))
      .flatMap(([file, code]) => early.filter((id) => code.includes(`'${id}'`)).map((id) => `${file}: ${id}`));
    expect(elsewhere).toEqual([]);
  });

  it.each([
    ['account', accountWords],
    ['tools', toolWords],
  ])("of the %s catalogue are named only where it is loaded", (name, catalogue) => {
    const words = Object.keys(catalogue);
    const without = Object.entries(sources)
      .filter(([file, code]) => !file.includes('/test/') && !code.includes(`import '@/i18n/${name}';`))
      .flatMap(([file, code]) => {
        const named = words.filter((id) => ["'", '"', '`'].some((quote) => code.includes(`${quote}${id}${quote}`)));
        // An id put together from its beginning, as `space.role.${role}`.
        const begun = [...code.matchAll(/`((?:[A-Za-z0-9]+\.)+)\$\{/g)]
          .map((match) => match[1] as string)
          .filter((start) => words.some((id) => id.startsWith(start)));
        return [...named, ...begun].map((id) => `${file}: ${id}`);
      });
    expect(without).toEqual([]);
  });

  it('are each defined in one catalogue only', () => {
    const seen = new Map<string, string>();
    for (const [name, catalogue] of Object.entries({ ...catalogues, admin: adminWords })) {
      for (const id of Object.keys(catalogue)) {
        expect(seen.get(id), `${id} is in ${seen.get(id)} and ${name}`).toBeUndefined();
        seen.set(id, name);
      }
    }
  });

  it('have the strength ladder the meter reads', () => {
    for (const n of [0, 1, 2, 3, 4]) {
      expect(en).toHaveProperty([`setup.admin.strength.${n}`]);
      expect(en).toHaveProperty([`newItem.strength.${n}`]);
    }
  });

  it('keep rich tags to the ones useRich renders', () => {
    for (const id of ids) {
      const tags = [...(messages[id] as string).matchAll(/<\/?(\w+)>/g)].map((m) => m[1]);
      for (const tag of tags) expect(['b', 'code', 'mono'], `${id}: <${tag}>`).toContain(tag);
    }
  });
});
