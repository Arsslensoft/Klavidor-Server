// What this web vault says it supports (`clientFeatures`), in the device of a sign-in and with a
// renewal. Only a server that lists `client-features` takes it: an older one refuses the member.

/** Names such as `opaque2`, `passkey-mldsa` and `device-proof-2`. */
export const CLIENT_FEATURES: readonly string[] = ['opaque2', 'device-proof-2'];

const SERVER_FEATURE = 'client-features';

let listed: boolean | undefined;

/** Takes note of what a config read lists. */
export function noteServerFeatures(features: readonly string[] | undefined): void {
  if (features) listed = features.includes(SERVER_FEATURE);
}

/** Whether the server listed `client-features` when last asked; undefined before it was. */
export function serverTakesFeatures(): boolean | undefined {
  return listed;
}

/** As on a page that has read no config, for tests. */
export function forgetServerFeatures(): void {
  listed = undefined;
}

/** The member to add to a device or to a renewal, or nothing. */
export function clientFeatures(names: readonly string[] = CLIENT_FEATURES): { clientFeatures?: string[] } {
  return listed ? { clientFeatures: [...names] } : {};
}

const isFields = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** A request body without `clientFeatures`, of its own or of its device; undefined when it has none. */
export function withoutClientFeatures(body: unknown): Record<string, unknown> | undefined {
  if (!isFields(body)) return undefined;
  if ('clientFeatures' in body) {
    const { clientFeatures: _, ...rest } = body;
    return rest;
  }
  const device = body['device'];
  if (isFields(device) && 'clientFeatures' in device) {
    const { clientFeatures: _, ...rest } = device;
    return { ...body, device: rest };
  }
  return undefined;
}
