import { beforeEach, describe, expect, it } from 'vitest';
import { clientFeatures, forgetServerFeatures, noteServerFeatures, withoutClientFeatures } from './clientFeatures';
import { thisDevice } from './device';

beforeEach(() => forgetServerFeatures());

describe('clientFeatures', () => {
  it('is left out until a config lists client-features', () => {
    expect(clientFeatures()).toEqual({});
    expect(thisDevice()).not.toHaveProperty('clientFeatures');
    noteServerFeatures(['sync']);
    expect(thisDevice()).not.toHaveProperty('clientFeatures');
    noteServerFeatures(['sync', 'client-features']);
    expect(thisDevice().clientFeatures).toEqual(['opaque2', 'device-proof-2']);
    expect(clientFeatures(['opaque2'])).toEqual({ clientFeatures: ['opaque2'] });
  });

  it('is taken out of a body or of its device', () => {
    expect(withoutClientFeatures({ grantType: 'refresh_token', clientFeatures: [] })).toEqual({
      grantType: 'refresh_token',
    });
    expect(withoutClientFeatures({ code: 'c', device: { name: 'n', clientFeatures: [] } })).toEqual({
      code: 'c',
      device: { name: 'n' },
    });
    expect(withoutClientFeatures({ device: { name: 'n' } })).toBeUndefined();
    expect(withoutClientFeatures(undefined)).toBeUndefined();
  });
});
