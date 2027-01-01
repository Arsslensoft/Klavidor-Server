// A website rule written in a note or a custom field: under a label that says its kind, so that it is
// read back as it was. The forms are the apps' (kemlock-core lib/features/convert/website_rules.dart).
import { isWebsite } from './convertText';
import { type MatchRule, type WebsiteRule, readWebsites, writeWebsites } from './websites';

/** The keys a rule is written under: an address on the default rule, one that is never filled, and any other rule. */
export const RULE_KEYS = ['website', 'neverFill', 'websiteRule'] as const;
export type RuleKey = (typeof RULE_KEYS)[number];

/** The word before the address under `websiteRule`, the same in every language. */
const RULE_WORDS: Partial<Record<MatchRule, string>> = {
  domain: 'baseDomain',
  host: 'host',
  startsWith: 'startsWith',
  exact: 'exact',
  regex: 'regex',
};

/** The stored entry of a rule. */
const entryOf = (rule: WebsiteRule) => writeWebsites([{ ...rule, uri: 'x' }]).uris[0] as Record<string, unknown>;

/** Whether two rules are stored alike. */
export const sameRule = (a: WebsiteRule, b: WebsiteRule): boolean =>
  a.uri === b.uri && JSON.stringify(entryOf(a)) === JSON.stringify(entryOf(b));

/**
 * A rule as a value: the address alone, `word address`, or for what those can't say (a kind or members
 * of a later version) its JSON.
 */
export function writtenRule(rule: WebsiteRule): { key: RuleKey; value: string } {
  const { uri, match, kept } = rule;
  if (kept === undefined && uri === uri.trim() && !/[\r\n]/.test(uri)) {
    if (match === 'default' && isWebsite(uri)) return { key: 'website', value: uri };
    if (match === 'never' && !uri.includes(' ')) return { key: 'neverFill', value: uri };
    const word = match === 'never' ? undefined : RULE_WORDS[match];
    if (word !== undefined) return { key: 'websiteRule', value: `${word} ${uri}` };
  }
  return { key: 'websiteRule', value: JSON.stringify({ ...entryOf(rule), uri }) };
}

/** The rule `value` says under `key`; undefined when it says none. */
export function readRule(key: RuleKey, value: string): WebsiteRule | undefined {
  if (key === 'website') return isWebsite(value) ? { uri: value, match: 'default' } : undefined;
  if (key === 'neverFill') return value.includes(' ') ? undefined : { uri: value, match: 'never' };
  if (value.startsWith('{')) {
    try {
      const entry: unknown = JSON.parse(value);
      return typeof entry === 'object' && entry !== null ? readWebsites({ uris: [entry] })[0] : undefined;
    } catch {
      return undefined;
    }
  }
  const space = value.indexOf(' ');
  if (space < 0) return undefined;
  const word = value.slice(0, space);
  const match = (Object.keys(RULE_WORDS) as MatchRule[]).find((rule) => RULE_WORDS[rule] === word);
  const uri = value.slice(space + 1).trim();
  return match === undefined || uri === '' ? undefined : { uri, match };
}
