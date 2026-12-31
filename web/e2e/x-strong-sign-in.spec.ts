// The stronger password sign-in (`opaque2`, docs/opaque2-pq-spec.md) and the second device key
// (docs/crypto.md, "Device proofs") on a real server, between the web vault and kemlock-core's phone
// (see x-core-client.spec.ts, whose checkout KEMLOCK_CORE_DIR names; without it this is skipped).
//
// Each journey makes an account of its own, which only the web vault and the phone ever sign in to,
// so that `everyone` can move it: every device of it says it supports `opaque2`. Every new account
// has a Secret Key. The admin sets the setting in the console and sets it back to Off afterwards, so
// it runs after 1-setup and leaves the other journeys as they were.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { type Browser, type Page, expect, test } from '@playwright/test';
import { newAccount } from './account';
import { freshCode, watchForCspProblems } from './helpers';
import { CORE, type PhoneAccount, phoneStep } from './phone';
import { chooseFromAccountMenu, newItem, nextCode, signInAsAdmin, signInWithPassword } from './signin';

const PASSWORD = 'a long pass phrase for the stronger sign-in';
const NEW_PASSWORD = 'another long pass phrase for the stronger sign-in';
const NOTES = ['Phone note', 'Web note'];
const REQUIRED = 'device-proof-required';

type Setting = 'off' | 'new-accounts' | 'everyone';

interface Member extends PhoneAccount {
  secretKey: string;
  /** The browser the account was made in, signed out again. */
  web: Page;
  problems: string[];
}

/** What a step of the phone says it holds. */
interface Holding {
  items: Array<{ kind: string; json: Record<string, unknown> }>;
  skipped: number;
  held: unknown[];
  unread: unknown[];
}

interface SignedIn extends Holding {
  totpStep: number | null;
  authProtocolVersion: number;
}

interface Renewed {
  renewed: boolean;
  bare: string;
}

test.skip(!CORE, 'Set KEMLOCK_CORE_DIR to a kemlock-core checkout to run the web vault against its code');

/** Sets who gets the stronger sign-in. `admin` has its vault open, and has it again afterwards. */
async function setStrongSignIn(admin: Page, value: Setting): Promise<void> {
  // The console's own menu has no entry for itself: a journey that failed there leaves it open.
  if (!new URL(admin.url()).pathname.startsWith('/admin')) await chooseFromAccountMenu(admin, 'Admin console');
  await admin.getByRole('link', { name: 'Server settings' }).first().click();
  const box = admin.getByLabel('Stronger password sign-in');
  await expect(box).toBeEnabled();
  if ((await box.inputValue()) !== value) {
    await box.selectOption(value);
    await admin.getByRole('button', { name: 'Save Security', exact: true }).click();
    const saved = admin.getByText('Saved.');
    const check = admin.getByRole('dialog');
    await expect(saved.or(check).first()).toBeVisible();
    if (await check.isVisible()) {
      await check.getByLabel('Code from your authenticator app').fill(await nextCode());
      await check.getByRole('button', { name: 'Confirm' }).click();
    }
    await expect(saved).toBeVisible();
  }
  await chooseFromAccountMenu(admin, 'My Vault');
}

/** Runs a journey with the setting at `value`, and leaves it off. */
async function withSetting(admin: Page, value: Setting, journey: () => Promise<void>): Promise<void> {
  await signInAsAdmin(admin);
  await setStrongSignIn(admin, value);
  // The vault locks after 15 idle minutes: a key now and then keeps the admin's open for the way back.
  const awake = setInterval(() => void admin.keyboard.press('Shift').catch(() => undefined), 60_000);
  try {
    await journey();
  } finally {
    clearInterval(awake);
    await setStrongSignIn(admin, 'off');
  }
}

/** Makes an account from an invitation, in a browser of its own, and signs that browser out. */
async function makeAccount(admin: Page, browser: Browser, name: string): Promise<Member> {
  const made = await newAccount(admin, browser, name, PASSWORD);
  await chooseFromAccountMenu(admin, 'My Vault');
  await webSignOut(made.page);
  const { email, password, secretKey, page } = made;
  return { email, password, secretKey, web: page, problems: watchForCspProblems(page) };
}

/** Signs the browser in, and answers which password sign-in its profile then names. */
async function webSignIn(page: Page, account: Member): Promise<number> {
  const profile = page.waitForResponse(
    (answer) =>
      new URL(answer.url()).pathname === '/kem/v1/account/profile' && answer.request().method() === 'GET' && answer.ok(),
    { timeout: 180_000 },
  );
  await signInWithPassword(page, account.email, account.password, account.secretKey);
  if (account.totpSecret) {
    const field = page.getByLabel('Code from your authenticator app');
    await expect(field).toBeVisible({ timeout: 90_000 });
    const { code, step } = await freshCode(account.totpSecret, account.totpStep);
    await field.fill(code);
    await page.getByRole('button', { name: 'Open the vault' }).click();
    account.totpStep = step;
  }
  await expect(page).toHaveURL(/\/vault$/, { timeout: 90_000 });
  return ((await (await profile).json()) as { authProtocolVersion: number }).authProtocolVersion;
}

async function webSignOut(page: Page): Promise<void> {
  await chooseFromAccountMenu(page, 'Sign out');
  await expect(page).toHaveURL(/\/sign-in/);
}

/** The end of an account's move to the stronger sign-in, which the web vault makes by itself. */
const moved = (page: Page) =>
  page.waitForResponse((answer) => answer.url().endsWith('/kem/v2/account/sign-in/commit') && answer.ok(), {
    timeout: 180_000,
  });

/** Turns on the authenticator app of the account signed in to `page`, the first second step. */
async function turnOnCode(page: Page, account: Member): Promise<void> {
  await chooseFromAccountMenu(page, 'Security');
  const app = page.locator('.row', { hasText: 'Authenticator app' }).first();
  await app.getByRole('button', { name: 'Set up' }).click();
  const secret = (await page.locator('.scan .cmd code').innerText({ timeout: 60_000 })).replace(/\s+/g, '');
  const { code, step } = await freshCode(secret);
  await page.getByLabel('Code from your authenticator app').fill(code);
  await page.getByRole('textbox', { name: 'Your master password, to prove it is you' }).fill(account.password);
  await page.getByRole('button', { name: 'Turn on two-step login' }).click();
  await expect(app.locator('.tag')).toHaveText('On', { timeout: 30_000 });
  account.totpSecret = secret;
  account.totpStep = step;
}

// A page load would sign out, so the journeys move by clicking.
async function allItems(page: Page): Promise<void> {
  await page.getByRole('link', { name: 'All items' }).first().click();
  await page.getByRole('searchbox', { name: 'Search the vault' }).fill('');
}

async function addNote(page: Page, title: string): Promise<void> {
  await allItems(page);
  await newItem(page, 'Note');
  await page.getByRole('main').getByLabel('Name', { exact: true }).fill(title);
  await page.getByRole('main').getByLabel('Note', { exact: true }).fill(`body of ${title}`);
  await page.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByRole('heading', { name: title, level: 1, exact: true })).toBeVisible({ timeout: 60_000 });
}

/** Each note opens and shows what was written in it. */
async function opens(page: Page, ...titles: string[]): Promise<void> {
  for (const title of titles) {
    await allItems(page);
    await page.getByRole('searchbox', { name: 'Search the vault' }).fill(title);
    const row = page.getByRole('row', { name: new RegExp(`(^|\\s)${title}(\\s|$)`) });
    await row.first().getByRole('link').first().click({ timeout: 90_000 });
    await expect(page.getByRole('main')).toContainText(`body of ${title}`);
  }
}

/** The phone has exactly these notes, all of them readable. */
function holds(report: Holding, titles: string[], when: string): void {
  const notes = report.items.filter((item) => item.kind === 'note').map((item) => String(item.json['title']));
  expect(notes.sort(), `the notes on the phone ${when}`).toEqual([...titles].sort());
  expect.soft([report.held, report.unread, report.skipped], `nothing left out on the phone ${when}`).toEqual([[], [], 0]);
}

async function phoneSignIn(folder: string, account: PhoneAccount): Promise<SignedIn> {
  const report = await phoneStep<SignedIn>(folder, 'signin', account);
  if (report.totpStep !== null) account.totpStep = report.totpStep;
  return report;
}

const phoneAddsNote = (folder: string, account: PhoneAccount, title: string) =>
  phoneStep<Holding>(folder, 'vault', account, { ops: [{ op: 'addNote', title, text: `body of ${title}` }] });

/** The folders of a journey's phones, removed with it. */
async function withPhones(journey: (folder: () => string) => Promise<void>): Promise<void> {
  const made: string[] = [];
  try {
    await journey(() => {
      const folder = mkdtempSync(join(tmpdir(), 'kemlock-strong-'));
      made.push(folder);
      return folder;
    });
  } finally {
    for (const folder of made) rmSync(folder, { recursive: true, force: true });
  }
}

/** Opens Devices & apps with its first request answered as to an ended access token, so the page renews. */
async function openDevicesWithEndedToken(page: Page): Promise<void> {
  await page.route(
    '**/kem/v1/devices',
    (route) =>
      route.fulfill({
        status: 401,
        headers: { 'WWW-Authenticate': 'DPoP error="invalid_token"' },
        contentType: 'application/problem+json',
        body: JSON.stringify({ type: 'urn:kemlock:problem:unauthorized', title: 'Unauthorized', status: 401 }),
      }),
    { times: 1 },
  );
  await chooseFromAccountMenu(page, 'Devices & apps');
}

/**
 * Has the page renew its session. Answers what the server said to the same renewal sent first without
 * its second proof, which it refuses before the refresh token is used where it holds a second key.
 */
async function renewWeb(page: Page): Promise<string> {
  let bare = '';
  await page.route('**/kem/v1/auth/token', async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    if (!bare && body['deviceProof']) {
      const { deviceProof: _, ...without } = body;
      const answer = await route.fetch({ postData: JSON.stringify(without) });
      const problem = (await answer.json()) as { type?: string };
      const said = problem.type?.split(':').pop() ?? `${answer.status()}`;
      // Without a nonce the server looks no further: the page's own try brings one.
      if (said !== 'use-dpop-nonce') bare = said;
    }
    await route.continue();
  });
  const renewed = page.waitForResponse((answer) => answer.url().endsWith('/kem/v1/auth/token') && answer.ok());
  await openDevicesWithEndedToken(page);
  await renewed;
  await page.unroute('**/kem/v1/auth/token');
  return bare;
}

/** Takes the second key out of the browser's record, and says whether there was one. */
function deleteSecondKey(page: Page): Promise<boolean> {
  return page.evaluate(
    () =>
      new Promise<boolean>((resolve, reject) => {
        const open = indexedDB.open('kemlock-crypto');
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
          let had = false;
          const tx = open.result.transaction('keys', 'readwrite');
          const store = tx.objectStore('keys');
          const read = store.get('dpop');
          read.onsuccess = () => {
            const { second, ...pair } = read.result as Record<string, unknown>;
            had = second !== undefined;
            store.put(pair, 'dpop');
          };
          tx.oncomplete = () => {
            open.result.close();
            resolve(had);
          };
          tx.onabort = () => reject(tx.error);
        };
      }),
  );
}

for (const withCode of [false, true]) {
  const second = withCode ? ', with an authenticator code' : '';

  test(`the web vault's sign-in moves an account and the phone follows${second}`, async ({ page, browser }) => {
    test.setTimeout(20 * 60_000);
    await withSetting(page, 'off', () =>
      withPhones(async (folder) => {
        const account = await makeAccount(page, browser, `web-moves${withCode ? '-code' : ''}`);
        const { web } = account;
        if (withCode) {
          // Set up signed in, and signed out again: the sign-ins below all take the code.
          await webSignIn(web, account);
          await turnOnCode(web, account);
          await webSignOut(web);
        }
        const phone = folder();

        await test.step('both sign in on the older sign-in and write a note', async () => {
          expect(await webSignIn(web, account)).toBe(1);
          await addNote(web, 'Web note');
          const report = await phoneSignIn(phone, account);
          expect(report.authProtocolVersion).toBe(1);
          holds(report, ['Web note'], 'at its first sign-in');
          holds(await phoneAddsNote(phone, account, 'Phone note'), NOTES, 'after it wrote');
          await webSignOut(web);
        });

        await setStrongSignIn(page, 'everyone');

        await test.step("the web vault's sign-in moves the account", async () => {
          const move = moved(web);
          await webSignIn(web, account);
          await move;
          await webSignOut(web);
          expect(await webSignIn(web, account)).toBe(2);
          await opens(web, ...NOTES);
        });

        await test.step("the phone's session from before the move still syncs and renews", async () => {
          holds(await phoneStep<Holding>(phone, 'vault', account), NOTES, 'after the move');
          expect(await phoneStep<Renewed>(phone, 'renew', account)).toEqual({ renewed: true, bare: REQUIRED });
        });

        await test.step('the phone signs out and in again and gets everything', async () => {
          await phoneStep(phone, 'signout', account);
          const report = await phoneSignIn(folder(), account);
          expect(report.authProtocolVersion).toBe(2);
          holds(report, NOTES, 'after it signed in again');
        });

        expect(account.problems).toEqual([]);
        await web.context().close();
      }),
    );
  });

  test(`the phone's sign-in moves an account and the web vault follows${second}`, async ({ page, browser }) => {
    test.setTimeout(20 * 60_000);
    await withSetting(page, 'off', () =>
      withPhones(async (folder) => {
        const account = await makeAccount(page, browser, `phone-moves${withCode ? '-code' : ''}`);
        const { web } = account;
        expect(await webSignIn(web, account)).toBe(1);
        if (withCode) await turnOnCode(web, account);
        await addNote(web, 'Web note');
        await webSignOut(web);

        await setStrongSignIn(page, 'everyone');

        const phone = folder();
        await test.step("the phone's sign-in moves the account", async () => {
          const report = await phoneSignIn(phone, account);
          // Asked before the web vault signs in again, which would else move it itself.
          expect(report.authProtocolVersion).toBe(2);
          holds(report, ['Web note'], 'after the move');
          holds(await phoneAddsNote(phone, account, 'Phone note'), NOTES, 'after it wrote');
        });

        await test.step('the web vault signs in after it', async () => {
          expect(await webSignIn(web, account)).toBe(2);
          await opens(web, ...NOTES);
        });

        // The change asks for a code too with a second step on; once without is enough here.
        if (!withCode) {
          await test.step('the password changed on the web is the one the phone signs in with', async () => {
            await chooseFromAccountMenu(web, 'Profile');
            const form = web.getByRole('region', { name: 'Master password' });
            await form.getByLabel('Current master password').fill(account.password);
            await form.getByLabel('New master password', { exact: true }).fill(NEW_PASSWORD);
            await form.getByLabel('Type it again').fill(NEW_PASSWORD);
            await form.getByRole('button', { name: 'Change master password' }).click();
            await expect(web.getByText('Your master password is changed, and your other devices are signed out.')).toBeVisible({
              timeout: 90_000,
            });
            expect(await phoneStep(folder(), 'refused', account)).toEqual({ refused: 'wrongPassword' });
            const report = await phoneSignIn(folder(), { ...account, password: NEW_PASSWORD });
            expect(report.authProtocolVersion).toBe(2);
            holds(report, NOTES, 'with the new password');
          });
        }

        expect(account.problems).toEqual([]);
        await web.context().close();
      }),
    );
  });
}

test('two sign-ins of one account at the same moment both end signed in', async ({ page, browser }) => {
  test.setTimeout(15 * 60_000);
  await withSetting(page, 'off', () =>
    withPhones(async (folder) => {
      const account = await makeAccount(page, browser, 'at-once');
      const context = await browser.newContext();
      const other = await context.newPage();
      const problems = watchForCspProblems(other);
      await setStrongSignIn(page, 'everyone');

      // Both are offered the move; the server keeps the first that finishes and refuses the other.
      const move = Promise.any([moved(account.web), moved(other)]);
      await Promise.all([webSignIn(account.web, account), webSignIn(other, account)]);
      await move;

      await addNote(account.web, 'Web note');
      await opens(other, 'Web note');
      const report = await phoneSignIn(folder(), account);
      expect(report.authProtocolVersion).toBe(2);
      holds(report, ['Web note'], 'after both sign-ins');

      expect([...account.problems, ...problems]).toEqual([]);
      await context.close();
      await account.web.context().close();
    }),
  );
});

test('both devices prove a second key, and a browser that lost its own signs in again', async ({ page, browser }) => {
  test.setTimeout(15 * 60_000);
  await withSetting(page, 'off', () =>
    withPhones(async (folder) => {
      const account = await makeAccount(page, browser, 'second-key');
      const { web } = account;
      const phone = folder();

      await test.step('after a sign-in the server holds a second key of each, and a renewal works', async () => {
        await webSignIn(web, account);
        await addNote(web, 'Web note');
        expect(await renewWeb(web)).toBe(REQUIRED);
        holds(await phoneSignIn(phone, account), ['Web note'], 'at its sign-in');
        expect(await phoneStep<Renewed>(phone, 'renew', account)).toEqual({ renewed: true, bare: REQUIRED });
      });

      await test.step("the browser's second key is deleted: signed out, and in again", async () => {
        await allItems(web);
        expect(await deleteSecondKey(web)).toBe(true);
        await web.reload();
        await expect(web.getByRole('button', { name: 'New item' })).toBeVisible({ timeout: 60_000 });
        await openDevicesWithEndedToken(web);
        await expect(web).toHaveURL(/\/sign-in/, { timeout: 60_000 });
        await expect(web.getByText(/This browser's sign-in key is gone or was replaced/)).toBeVisible();

        await webSignIn(web, account);
        await opens(web, 'Web note');
        expect(await renewWeb(web)).toBe(REQUIRED);
        holds(await phoneStep<Holding>(phone, 'vault', account), ['Web note'], 'after the browser signed in again');
      });

      expect(account.problems).toEqual([]);
      await web.context().close();
    }),
  );
});

test('an account made with the setting on starts on the stronger sign-in', async ({ page, browser }) => {
  test.setTimeout(10 * 60_000);
  // With `new-accounts` no account is moved, so this one can only have started there.
  await withSetting(page, 'new-accounts', () =>
    withPhones(async (folder) => {
      const account = await makeAccount(page, browser, 'born-strong');
      expect(await webSignIn(account.web, account)).toBe(2);
      await addNote(account.web, 'Web note');
      const report = await phoneSignIn(folder(), account);
      expect(report.authProtocolVersion).toBe(2);
      holds(report, ['Web note'], 'at its sign-in');

      expect(account.problems).toEqual([]);
      await account.web.context().close();
    }),
  );
});
