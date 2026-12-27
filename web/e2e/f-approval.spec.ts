import { expect, test } from '@playwright/test';
import { askForApproval, fingerprintGroups, matchGroups, newAccount, typeWords } from './account';
import { watchForCspProblems } from './helpers';
import { chooseFromAccountMenu, signInAsAdmin } from './signin';

// The words of a sign-in request, on the device that approves it (8-device-approval is the plain
// journey). A wrong word is one of three tries and approves nothing; the right words then approve.
// Three wrong tries deny the request, and the device that asked is told.

const PASSWORD = 'a long pass phrase for the approval journey';
const WRONG = "Those are not this request's words. Check the new device.";

test('a wrong word is a try, the right words approve, and three wrong tries deny', async ({ page, browser }) => {
  test.setTimeout(420_000);
  await signInAsAdmin(page);
  const account = await newAccount(page, browser, 'approval', PASSWORD);
  const open = account.page;
  const problems = watchForCspProblems(open);
  await chooseFromAccountMenu(open, 'Devices & apps');
  const groups = await fingerprintGroups(open);
  const request = open.locator('section.approval');
  const approve = request.getByRole('button', { name: /^Approve / });
  const boxes = request.getByRole('textbox', { name: /^Word \d$/ });

  // One wrong word, then the right ones.
  const first = await browser.newContext();
  const fresh = await first.newPage();
  const words = await askForApproval(fresh, account.email);
  await typeWords(request, ['nothing', ...words.slice(1)]);
  await approve.click();
  await expect(request.getByText(`${WRONG} 2 tries left.`)).toBeVisible();
  await expect(boxes.first()).toHaveValue('');
  await expect(approve).toBeDisabled();
  await typeWords(request, words);
  await approve.click();
  // The account has no second step: its master password is the proof.
  await request.getByLabel('Your master password, to prove it is you').fill(PASSWORD);
  await approve.click();
  await matchGroups(fresh, groups);
  await expect(fresh).toHaveURL(/\/vault$/, { timeout: 90_000 });
  await expect(request).toHaveCount(0, { timeout: 60_000 });
  await first.close();

  // Three wrong tries.
  const second = await browser.newContext();
  const refused = await second.newPage();
  const others = await askForApproval(refused, account.email);
  // Every word moved one place along: the right words, in the wrong order.
  const shuffled = [...others.slice(1), ...others.slice(0, 1)];
  const wrong = shuffled.join(' ') === others.join(' ') ? others.map(() => 'nothing') : shuffled;
  for (const left of ['2 tries left.', '1 try left.']) {
    await typeWords(request, wrong);
    await approve.click();
    await expect(request.getByText(`${WRONG} ${left}`)).toBeVisible();
  }
  await typeWords(request, wrong);
  await approve.click();
  await expect(open.getByText('Three wrong tries: the request was denied.').first()).toBeVisible();
  await expect(open.getByRole('textbox', { name: /^Word \d$/ })).toHaveCount(0);
  await expect(refused.getByText('The other device refused this request.')).toBeVisible({ timeout: 60_000 });

  expect(problems).toEqual([]);
  await second.close();
  await account.context.close();
});
