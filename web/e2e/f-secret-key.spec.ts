import { expect, test } from '@playwright/test';
import { SECRET_KEY, fillInvitation, inviteLink } from './account';
import { expectAccessible, watchForCspProblems } from './helpers';
import { signInAsAdmin, signInWithPassword } from './signin';
import { readState } from './state';

// A new account's Secret Key, on the real server: sign-up shows it on an emergency sheet and goes on
// only once its last group is typed, and a browser that has never seen the account asks for it
// beside the master password.

const PASSWORD = 'a long pass phrase for the secret key journey';

test('sign-up shows a Secret Key, and a clean browser asks for it', async ({ page, browser }) => {
  test.setTimeout(420_000);
  await signInAsAdmin(page);
  const email = `secret-key-${Date.now()}@example.co`;
  const link = await inviteLink(page, email);

  const context = await browser.newContext();
  const first = await context.newPage();
  const problems = watchForCspProblems(first);
  await fillInvitation(first, link, email, PASSWORD);

  const shown = first.getByTestId('secret-key');
  await expect(shown).toBeVisible({ timeout: 90_000 });
  const secretKey = (await shown.innerText()).trim();
  expect(secretKey).toMatch(SECRET_KEY);
  await expectAccessible(first);

  // Anything but the key's last group keeps the sheet on screen.
  const last = first.getByLabel(/type the last 5 characters/);
  await last.fill(secretKey.endsWith('00000') ? '11111' : '00000');
  await first.getByRole('button', { name: 'Make my account' }).click();
  await expect(first.getByText('Those are not the last 5 characters.')).toBeVisible();
  await expect(first.getByRole('heading', { name: 'Your account is ready' })).toHaveCount(0);
  await last.fill(secretKey.slice(-5));
  await first.getByRole('button', { name: 'Make my account' }).click();
  await expect(first.getByRole('heading', { name: 'Your account is ready' })).toBeVisible({ timeout: 90_000 });
  expect(problems).toEqual([]);
  await context.close();

  // A clean browser: the password alone is not enough, and neither is another account's key.
  const clean = await browser.newContext();
  const again = await clean.newPage();
  await signInWithPassword(again, email, PASSWORD);
  await expect(again.getByRole('alert')).toContainText('this account has a Secret Key', { timeout: 60_000 });
  const another = readState().secretKey;
  expect(another, 'the setup journey saved the admin key').toBeTruthy();
  await signInWithPassword(again, email, PASSWORD, another);
  await expect(again.getByRole('alert')).toContainText('The email, password or Secret Key is wrong.', {
    timeout: 60_000,
  });
  await signInWithPassword(again, email, PASSWORD, secretKey);
  await expect(again).toHaveURL(/\/vault$/, { timeout: 90_000 });
  await expect(again.getByRole('button', { name: 'New item' })).toBeVisible();
  await clean.close();
});
