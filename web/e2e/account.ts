// A throwaway account for a journey that changes how an account is signed in to, so the setup admin
// stays as the other journeys expect it, and the steps those journeys share.
import { type Browser, type BrowserContext, type Locator, type Page, expect } from '@playwright/test';
import { chooseFromAccountMenu, choosePassword, nextCode, saveSheet } from './signin';

export const SECRET_KEY = /^KL2(-[0-9A-Z]{5}){11}$/;

export interface Account {
  email: string;
  password: string;
  secretKey: string;
  /** The browser the account was made in: it holds the Secret Key and has the vault open. */
  context: BrowserContext;
  page: Page;
}

/** Invites an address from the admin console and returns the link. `admin` is signed in as the admin. */
export async function inviteLink(admin: Page, email: string): Promise<string> {
  await chooseFromAccountMenu(admin, 'Admin console');
  await admin.getByRole('link', { name: 'Users & spaces' }).first().click();
  await admin.getByLabel('Email to invite').fill(email);
  await admin.getByRole('button', { name: 'Invite', exact: true }).click();
  const link = admin.locator('span.mono', { hasText: '/invite?token=' });
  const check = admin.getByRole('dialog');
  // A write of the console asks for a code unless one was given a moment ago.
  await expect(link.or(check).first()).toBeVisible();
  if (await check.isVisible()) {
    await check.getByLabel('Code from your authenticator app').fill(await nextCode());
    await check.getByRole('button', { name: 'Confirm' }).click();
  }
  return (await link.innerText()).trim();
}

/** Opens the invitation and sends the form. The emergency sheet shows next. */
export async function fillInvitation(page: Page, link: string, email: string, password: string): Promise<void> {
  await page.goto(link);
  await page.getByLabel('The address your invitation was sent to').fill(email);
  await page.getByLabel('Master password', { exact: true }).fill(password);
  await page.getByLabel('Type it again').fill(password);
  await page.getByRole('button', { name: 'Make my account' }).click();
}

/**
 * Makes an account from an invitation, in a browser of its own, and opens its vault. The address is one
 * of its own made from `name`, unless the journey needs a certain one.
 */
export async function newAccount(
  admin: Page,
  browser: Browser,
  name: string,
  password: string,
  email = `${name}-${Date.now()}@example.co`,
): Promise<Account> {
  const link = await inviteLink(admin, email);
  const context = await browser.newContext();
  const page = await context.newPage();
  await fillInvitation(page, link, email, password);
  const secretKey = await saveSheet(page);
  await expect(page.getByRole('heading', { name: 'Your account is ready' })).toBeVisible({ timeout: 90_000 });
  await page.getByRole('link', { name: 'Open my vault' }).click();
  await expect(page.getByRole('button', { name: 'New item' })).toBeVisible();
  return { email, password, secretKey, context, page };
}

/**
 * In a browser with no session: asks another device to approve the sign-in, and returns the five words
 * this one shows.
 */
export async function askForApproval(page: Page, email: string): Promise<string[]> {
  await page.goto('/sign-in');
  await page.getByLabel('Email').fill(email);
  await page.getByRole('button', { name: 'Continue' }).click();
  await choosePassword(page);
  await page.getByRole('link', { name: 'Sign in with another device' }).click();
  await expect(page).toHaveURL(/\/sign-in\/device/);
  return shownWords(page);
}

/** The five words on the screen of the device that asks. */
export async function shownWords(page: Page): Promise<string[]> {
  const phrase = page.getByLabel('The words on this screen');
  await expect(phrase).toHaveText(/^[a-z-]+( [a-z-]+){4}$/, { timeout: 60_000 });
  return ((await phrase.textContent()) ?? '').trim().split(' ');
}

/** Types into the five boxes of a sign-in request, on the device that approves it. */
export async function typeWords(request: Locator, words: readonly string[]): Promise<void> {
  const boxes = request.getByRole('textbox', { name: /^Word \d$/ });
  await expect(boxes).toHaveCount(5, { timeout: 60_000 });
  for (const [i, word] of words.entries()) await boxes.nth(i).fill(word);
}

/** The twelve groups of the account's fingerprint, as the Devices page on screen shows them. */
export async function fingerprintGroups(page: Page): Promise<string[]> {
  const shown = page.getByRole('region', { name: "Your account's key fingerprint" }).locator('.fp-digits');
  await expect(shown).toHaveCount(12);
  return shown.allTextContents();
}

/** On the approved device: types the groups left out and goes on. */
export async function matchGroups(page: Page, groups: readonly string[]): Promise<void> {
  await expect(page.getByText('Type the hidden groups as your other device shows them')).toBeVisible({ timeout: 60_000 });
  for (const input of await page.getByLabel(/^Group \d+$/).all()) {
    const label = await input.evaluate((element) => (element as HTMLInputElement).labels?.[0]?.textContent ?? '');
    await input.fill(groups[Number(label.replace('Group ', '')) - 1] ?? '');
  }
  await page.getByRole('button', { name: 'They are the same' }).click();
}
