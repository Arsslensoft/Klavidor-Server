import { expect, test } from '@playwright/test';
import { expectAccessible, watchForCspProblems } from './helpers';
import { newItem, signInAsAdmin } from './signin';

// Change type: a note that holds recovery codes becomes recovery codes in one go, and Undo gives the
// note back. Real server and real worker. A page reload signs you out (tokens live in memory), so
// the journey moves only by clicking.

const NAME = 'Journey GitHub recovery codes';
const SERVICE = 'Journey GitHub';
const CODES = 'a1b2c-d3e4f\n12345-67890';

test('a note of recovery codes changes to recovery codes, and back with Undo', async ({ page }) => {
  test.setTimeout(300_000);
  const problems = watchForCspProblems(page);
  await signInAsAdmin(page);

  await newItem(page, 'Note');
  await page.getByLabel('Name', { exact: true }).fill(NAME);
  await page.getByLabel('Note', { exact: true }).fill(CODES);
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByRole('heading', { name: NAME, level: 1 })).toBeVisible({ timeout: 60_000 });

  await page.getByRole('button', { name: `More actions for ${NAME}` }).click();
  await page.getByRole('menuitem', { name: 'Change type' }).click();
  const dialog = page.getByRole('dialog', { name: 'Change to' });
  const suggested = dialog.getByRole('button', { name: /Recovery codes/ });
  await expect(suggested).toContainText('Suggested');
  await expectAccessible(page);
  await suggested.click();

  await expect(page.getByRole('heading', { name: 'New recovery codes', level: 1 })).toBeVisible();
  await expect(page.getByText('Saving moves the original to the Trash.')).toBeVisible();
  await expect(page.getByLabel('Service', { exact: true })).toHaveValue(SERVICE);
  await expect(page.getByLabel('Codes', { exact: true })).toHaveValue(CODES);
  // The address says which item and which type, nothing of what it holds.
  expect(page.url()).not.toContain('a1b2c');
  await expectAccessible(page);

  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByRole('heading', { name: SERVICE, exact: true, level: 1 })).toBeVisible({ timeout: 60_000 });
  await expect(page.getByText('Type changed')).toBeVisible();

  await page.getByRole('button', { name: 'Undo' }).click();
  await expect(page.getByRole('heading', { name: NAME, level: 1 })).toBeVisible({ timeout: 60_000 });
  // The recovery codes are gone, and the note is the one item of that name again.
  await page.getByRole('link', { name: 'All items' }).first().click();
  await expect(page.getByRole('heading', { name: 'All items', level: 1 })).toBeVisible();
  await expect(page.getByRole('link', { name: new RegExp(NAME) })).toHaveCount(1);
  await expect(page.getByRole('link', { name: new RegExp(`${SERVICE}(?! recovery codes)`) })).toHaveCount(0);

  expect(problems).toEqual([]);
});
