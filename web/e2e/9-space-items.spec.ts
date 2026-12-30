import { expect, test } from '@playwright/test';
import { expectAccessible, watchForCspProblems } from './helpers';
import { chooseFromAccountMenu, newItem, nextCode, signInAsAdmin } from './signin';
import { ADMIN } from './state';

// Items for a space owner: New item offers the collections the account may write to, and the item
// is sealed in the worker under that collection's key and written with its `collectionId`.

test('a login saved to a space collection is sealed there and can be edited', async ({ page }) => {
  test.setTimeout(300_000);
  const problems = watchForCspProblems(page);
  await page.route('**/kem/v1/placement', (route) =>
    route.fulfill({
      status: 404,
      contentType: 'application/problem+json',
      body: JSON.stringify({ type: 'urn:kemlock:problem:not-found', title: 'Not found', status: 404 }),
    }),
  );
  await signInAsAdmin(page);

  // A space of my own, with one collection: the worker makes both keys and seals them to me.
  await page.getByRole('link', { name: 'Spaces' }).first().click();
  await expect(page.getByRole('heading', { name: 'Spaces', level: 1 })).toBeVisible();
  await page.getByLabel('Space name').fill('Item space');
  await page.getByLabel('First collection').fill('Shared logins');
  await page.getByRole('button', { name: 'Make the space' }).click();
  await expect(page.getByRole('heading', { name: 'Item space', level: 1 })).toBeVisible({ timeout: 60_000 });

  // New item: pick the collection, and watch what the server is sent.
  await newItem(page, 'Login');
  await expect(page.getByRole('heading', { name: 'New login' })).toBeVisible();
  const where = page.getByLabel('Save to');
  await expect(where).toBeVisible({ timeout: 60_000 });
  await where.selectOption({ label: 'Item space: Shared logins' });
  await expectAccessible(page);
  await page.getByLabel('Name', { exact: true }).fill('Team VPN');
  await page.getByLabel('Username').fill('ops@example.org');
  await page.getByLabel('Password', { exact: true }).fill('Space-journey-pass-1!');
  await page.getByLabel('Website 1', { exact: true }).fill('https://vpn.example.org');
  const put = page.waitForRequest(
    (request) => request.method() === 'PUT' && new URL(request.url()).pathname.startsWith('/kem/v1/items/'),
  );
  await page.getByRole('button', { name: 'Save' }).click();
  const body = JSON.parse((await put).postData() ?? '{}') as Record<string, unknown>;
  expect(body['owner']).toMatch(/^space:[0-9a-f-]{36}$/);
  expect(body['collectionId']).toMatch(/^[0-9a-f-]{36}$/);
  expect(body['revision']).toBe(1);
  expect(JSON.stringify(body)).not.toContain('Space-journey-pass-1!');
  expect(JSON.stringify(body)).not.toContain('Team VPN');
  await expect(page.getByRole('heading', { name: 'Team VPN', level: 1 })).toBeVisible();

  // Edit: the item stays in its collection, one revision on, and the page says where it lives.
  await page.getByRole('link', { name: 'Edit' }).first().click();
  await expect(page.getByText(/In the space collection Item space: Shared logins/)).toBeVisible();
  await expect(page.getByLabel('Save to')).toHaveCount(0);
  const edit = page.waitForRequest(
    (request) => request.method() === 'PUT' && new URL(request.url()).pathname.startsWith('/kem/v1/items/'),
  );
  await page.getByLabel('Name', { exact: true }).fill('Team VPN (new)');
  await page.getByRole('button', { name: 'Save' }).click();
  const second = JSON.parse((await edit).postData() ?? '{}') as Record<string, unknown>;
  expect(second['revision']).toBe(2);
  expect(second['collectionId']).toBe(body['collectionId']);
  expect(second['owner']).toBe(body['owner']);
  await expect(page.getByRole('heading', { name: 'Team VPN (new)', level: 1 })).toBeVisible();

  expect(problems).toEqual([]);
});

test('an owner deletes a space from its page', async ({ page }) => {
  test.setTimeout(300_000);
  const problems = watchForCspProblems(page);
  await signInAsAdmin(page);
  // One of its own, so no other journey misses it.
  const name = `Doomed space ${Date.now()}`;
  await page.getByRole('link', { name: 'Spaces' }).first().click();
  await page.getByLabel('Space name').fill(name);
  await page.getByLabel('First collection').fill('Old things');
  await page.getByRole('button', { name: 'Make the space' }).click();
  await expect(page.getByRole('heading', { name, level: 1 })).toBeVisible({ timeout: 60_000 });

  await page.getByRole('button', { name: 'Delete this space' }).click();
  await expectAccessible(page);
  await page.getByLabel(`Type ${name} to confirm`).fill(name);
  await page.getByLabel('Your master password').fill(ADMIN.password);
  await page
    .getByLabel(/^(Code from your authenticator app, or your recovery code|The code from the email)$/)
    .fill(await nextCode());
  await page.getByRole('button', { name: 'Delete the space for good' }).click();
  await expect(page.getByRole('heading', { name: 'Spaces', level: 1 })).toBeVisible({ timeout: 60_000 });
  await expect(page.getByText(name)).toHaveCount(0);
  expect(problems).toEqual([]);
});

// 5-admin.spec.ts drives the console over a mocked API; this one deletes a space the server really has.
test('an admin deletes a space from the console, and it is gone from the vault', async ({ page }) => {
  test.setTimeout(300_000);
  await signInAsAdmin(page);
  const name = `Closed space ${Date.now()}`;
  await page.getByRole('link', { name: 'Spaces' }).first().click();
  await page.getByLabel('Space name').fill(name);
  await page.getByLabel('First collection').fill('Old things');
  await page.getByRole('button', { name: 'Make the space' }).click();
  await expect(page.getByRole('heading', { name, level: 1 })).toBeVisible({ timeout: 60_000 });
  const short = /\/spaces\/([0-9a-f]{8})/.exec(page.url())?.[1] ?? '';
  expect(short).toHaveLength(8);

  await chooseFromAccountMenu(page, 'Admin console');
  await page.getByRole('link', { name: 'Users & spaces' }).click();
  await page.getByRole('button', { name: `Delete ${short}` }).click();
  await page.getByLabel(`Type ${short} to confirm`).fill(short);
  await page.getByRole('button', { name: 'Delete the space for good' }).click();
  const check = page.getByRole('dialog').filter({ has: page.getByRole('heading', { name: "Confirm it's you" }) });
  await check.getByLabel('Code from your authenticator app').fill(await nextCode());
  await check.getByRole('button', { name: 'Confirm' }).click();
  await expect(page.getByText(`Space ${short} was deleted.`)).toBeVisible({ timeout: 60_000 });
  await expect(page.getByRole('button', { name: `Delete ${short}` })).toHaveCount(0);

  await chooseFromAccountMenu(page, 'My Vault');
  await page.getByRole('link', { name: 'Spaces' }).first().click();
  await expect(page.getByRole('heading', { name: 'Spaces', level: 1 })).toBeVisible();
  await expect(page.getByText(name)).toHaveCount(0);
});
