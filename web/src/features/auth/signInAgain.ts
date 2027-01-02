// Single sign-on that the provider makes anew, for opening a vault that was locked: the provider
// asks the person to sign in even where it still holds a session for them.
import { createSsoApi } from '@/api/sso';
import { api } from '@/app/services';
import { webAddress } from '@/lib/web-address';
import { beginSso } from './ssoFlow';

/** Leaves the page for the provider. It comes back to /sign-in/sso. */
export async function signInAgainWithSso(email: string, next: string | undefined): Promise<void> {
  const deps = { sso: createSsoApi(api), origin: location.origin };
  const address = webAddress(await beginSso(deps, email, next, { freshLogin: true }), { httpsOnly: true });
  if (!address) throw new Error('the sign-in provider returned an invalid authorization address');
  location.assign(address);
}
