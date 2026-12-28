import { expect, test } from '@playwright/test';
import { SECRET_KEY, newAccount } from './account';
import { watchForCspProblems } from './helpers';
import { chooseFromAccountMenu, newItem, saveSheet, signInAsAdmin, signInWithPassword } from './signin';

// Replacing the vault key with a new Secret Key and a new Recovery Kit, on the real server, by an
// account of its own that has a space. A clean browser then opens the vault with the new sheet, not
// with the old one, and shows the space's item with nothing to warn about.

const PASSWORD = 'a long pass phrase for the new vault key journey';

test('the vault key is replaced with a new Secret Key, and the new sheet signs in', async ({ page, browser }) => {
  test.setTimeout(480_000);
  await signInAsAdmin(page);
  const account = await newAccount(page, browser, 'vault-key', PASSWORD);
  const open = account.page;
  const problems = watchForCspProblems(open);

  await newItem(open, 'Login');
  await open.getByLabel('Name', { exact: true }).fill('Kept through the change');
  await open.getByLabel('Username').fill('vault-key@example.org');
  await open.getByLabel('Password', { exact: true }).fill('Vault-key-journey-1!');
  await open.getByRole('button', { name: 'Save' }).click();
  await expect(open.getByRole('heading', { name: 'Kept through the change', level: 1 })).toBeVisible();

  // A space of its own with a login in it, and the space's signed list of items stored.
  await open.getByRole('link', { name: 'Spaces' }).first().click();
  await open.getByLabel('Space name').fill('Kept space');
  await open.getByLabel('First collection').fill('Shared');
  await open.getByRole('button', { name: 'Make the space' }).click();
  await expect(open.getByRole('heading', { name: 'Kept space', level: 1 })).toBeVisible({ timeout: 60_000 });
  await newItem(open, 'Login');
  const where = open.getByLabel('Save to');
  await expect(where).toBeVisible({ timeout: 60_000 });
  await where.selectOption({ label: 'Kept space: Shared' });
  await open.getByLabel('Name', { exact: true }).fill('Shared through the change');
  await open.getByLabel('Username').fill('team@example.org');
  await open.getByLabel('Password', { exact: true }).fill('Vault-key-journey-2!');
  const listed = open.waitForResponse(
    (response) =>
      response.request().method() === 'PUT' &&
      /\/kem\/v1\/manifests\/space(:|%3A)/.test(response.url()) &&
      response.ok(),
    { timeout: 60_000 },
  );
  await open.getByRole('button', { name: 'Save' }).click();
  await listed;
  await expect(open.getByRole('heading', { name: 'Shared through the change', level: 1 })).toBeVisible();

  await chooseFromAccountMenu(open, 'Security');
  await expect(open.getByRole('heading', { name: 'Account security', level: 1 })).toBeVisible();
  await open.getByRole('button', { name: 'Replace vault key', exact: true }).click();
  const form = open.locator('form').filter({ has: open.getByRole('button', { name: 'Replace vault key now' }) });
  await expect(form.getByRole('checkbox', { name: 'Also make a new Secret Key' })).toBeChecked();
  await expect(form.getByRole('checkbox', { name: /Recovery Kit/ })).toBeChecked();
  await form.getByLabel('Master password', { exact: true }).fill(PASSWORD);
  await form.getByRole('button', { name: 'Replace vault key now' }).click();

  // The new sheet comes before anything is replaced, then one piece of the new kit is typed.
  const newKey = await saveSheet(open, 'I saved the new sheet');
  expect(newKey).toMatch(SECRET_KEY);
  expect(newKey).not.toBe(account.secretKey);
  const confirm = open.getByTestId('confirm-install');
  await expect(confirm).toBeVisible({ timeout: 120_000 });
  const piece = await confirm.getByTestId('rotated-kit-piece-1').innerText();
  await confirm.getByLabel('Type any one piece to show you kept it').fill(piece);
  await confirm.getByRole('button', { name: 'Replace vault key now' }).click();

  const done = open.getByTestId('rotated');
  await expect(done).toContainText('Your vault key was replaced.', { timeout: 180_000 });
  await expect(done).toContainText('Your Secret Key changed too.');
  await done.getByRole('button', { name: 'I have saved it' }).click();
  await expect(done).toHaveCount(0);
  expect(problems).toEqual([]);
  await account.context.close();

  // A clean browser: the old key opens nothing, the new one opens the vault and the item is there.
  const clean = await browser.newContext();
  const fresh = await clean.newPage();
  await signInWithPassword(fresh, account.email, PASSWORD, account.secretKey);
  await expect(fresh.getByRole('alert')).toContainText('The email, password or Secret Key is wrong.', {
    timeout: 60_000,
  });
  await signInWithPassword(fresh, account.email, PASSWORD, newKey);
  await expect(fresh).toHaveURL(/\/vault$/, { timeout: 90_000 });
  await expect(fresh.getByRole('row', { name: /Kept through the change/ })).toBeVisible({ timeout: 90_000 });
  // Shown only because the space's list, signed again, names it: this browser has no earlier record.
  await expect(fresh.getByRole('row', { name: /Shared through the change/ })).toBeVisible({ timeout: 90_000 });
  await expect(fresh.getByText('A signed list of items the server sent could not be verified.')).toHaveCount(0);
  await expect(fresh.getByText(/can't (be confirmed as|confirm that (it is|they are)) genuine/)).toHaveCount(0);
  await clean.close();
});
