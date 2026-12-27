// I-03 on the phone, second half: the web page approves the phone, and prints the twelve groups that phone/i03-sso.sh types from. PHRASE is
// the five words the phone shows: the page never shows them, and they are typed into it.
await step('I-03 P: the web page takes the phone words and approves', async () => {
  const w = globalThis.ssoPhone, m = w.locator('main');
  await go(w, '/devices', 2000);
  if (!globalThis.PHRASE) throw new Error('Set PHRASE to the five words the phone shows');
  await until('the request is there', async () => /Sign-in request:/.test(await m.innerText()), 20000);
  const seen = await m.innerText();
  if (seen.includes(PHRASE)) throw new Error('the page shows the words itself');
  await approve(w, 'ssoPhone', PHRASE);
  await until('the request is gone', async () => !/Sign-in request:/.test(await m.innerText()), 15000);
  return 'groups ' + [...seen.matchAll(/Group \d+:\s*(\d{5})/g)].map((x) => x[1]).join(' ');
});
