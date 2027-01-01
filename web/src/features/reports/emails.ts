/** The longest an email address can be (RFC 5321). */
const MAX_EMAIL_LENGTH = 254;

/**
 * Whether `text` is shaped as an address: one `@` with text before it, no blank, and a dot inside what
 * follows. Read part by part: a username of a shared login may be anything, and one pattern with two
 * ways to split a run of dots costs the square of its length.
 */
function isEmail(text: string): boolean {
  if (text.length > MAX_EMAIL_LENGTH || /\s/.test(text)) return false;
  const [local, domain, more] = text.split('@');
  return more === undefined && !!local && !!domain && domain.slice(1, -1).includes('.');
}
/** The most addresses the page offers from the vault. */
const MAX_VAULT_EMAILS = 50;

/** The usernames of the logins that look like email addresses, lower case, each once, sorted. */
export function emailsOf(usernames: readonly string[]): string[] {
  const found = new Set<string>();
  for (const username of usernames) {
    const email = username.trim().toLowerCase();
    if (isEmail(email)) found.add(email);
  }
  return [...found].sort().slice(0, MAX_VAULT_EMAILS);
}
