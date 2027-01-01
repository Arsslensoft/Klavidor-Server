import { describe, expect, it } from 'vitest';
import { emailsOf } from './emails';

describe('emailsOf', () => {
  it('keeps the usernames that look like emails, lower case, each once, sorted', () => {
    expect(emailsOf(['Sam@Example.org', 'sam@example.org', 'not an email', 'a@b', ' z@y.example ', ''])).toEqual(['sam@example.org', 'z@y.example']);
  });

  it('reads the shape part by part: one `@`, and a dot inside the domain', () => {
    expect(emailsOf(['a@b@c.d', 'a@.b', 'a@b.', '@b.c', 'a@b..c', 'a@b.c.d'])).toEqual(['a@b..c', 'a@b.c.d']);
  });

  it('skips a username too long to be an address', () => {
    expect(emailsOf([`a@${'.'.repeat(500_000)}@`, `${'a'.repeat(300)}@example.org`])).toEqual([]);
  });
});
