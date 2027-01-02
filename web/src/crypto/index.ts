// The page's side of the crypto worker: `crypto` is the only way the web vault touches a key. It
// starts the worker on first use and turns each call into a typed message.
//
// Binary values are base64url strings (the wire form of docs/crypto.md); secrets that stay in the
// browser are handles. A password given as a `Uint8Array` is transferred to the worker, which
// wipes it.

import {
  CryptoError,
  type CryptoApi,
  type OpName,
  type Ops,
  type WorkerRequest,
  type WorkerResponse,
} from './types';
import { spawnCryptoWorker } from '@/crypto/spawn';

export * from './types';

/** What the client needs of a `Worker`; the tests give it a fake. */
export interface WorkerPort {
  postMessage(message: WorkerRequest, transfer?: Transferable[]): void;
  addEventListener(type: 'message', listener: (event: { data: unknown }) => void): void;
  addEventListener(type: 'error' | 'messageerror', listener: (event: unknown) => void): void;
  terminate?(): void;
}

interface Pending {
  resolve(value: unknown): void;
  reject(error: unknown): void;
}

/** Makes a client over any worker; `crypto` below is one over the real worker. */
export function createCryptoClient(factory: () => WorkerPort): CryptoApi {
  let port: WorkerPort | undefined;
  let nextId = 1;
  const pending = new Map<number, Pending>();

  function failAll(code: 'unavailable'): void {
    const error = new CryptoError(code);
    for (const entry of pending.values()) entry.reject(error);
    pending.clear();
    port?.terminate?.();
    port = undefined;
  }

  function start(): WorkerPort {
    if (port) return port;
    const created = factory();
    created.addEventListener('message', (event) => {
      const response = event.data as WorkerResponse;
      const entry = pending.get(response.id);
      if (!entry) return;
      pending.delete(response.id);
      if (response.ok) entry.resolve(response.result);
      else entry.reject(new CryptoError(response.code));
    });
    created.addEventListener('error', () => failAll('unavailable'));
    created.addEventListener('messageerror', () => failAll('unavailable'));
    port = created;
    return created;
  }

  function call<Op extends OpName>(
    op: Op,
    args: Ops[Op]['args'],
    transfer: Transferable[] = [],
  ): Promise<Ops[Op]['result']> {
    return new Promise((resolve, reject) => {
      let worker: WorkerPort;
      try {
        worker = start();
      } catch {
        reject(new CryptoError('unavailable'));
        return;
      }
      const id = nextId++;
      pending.set(id, { resolve: resolve as (value: unknown) => void, reject });
      try {
        worker.postMessage({ id, op, args }, transfer);
      } catch {
        pending.delete(id);
        reject(new CryptoError('invalid'));
      }
    });
  }

  return {
    masterKey: (password, kdf) =>
      call('masterKey', [password, kdf], typeof password === 'string' ? [] : [password.buffer as ArrayBuffer]),
    opaqueRegisterStart: (masterKey) => call('opaqueRegisterStart', [masterKey]),
    opaqueRegisterFinish: (state, masterKey, response) =>
      call('opaqueRegisterFinish', [state, masterKey, response]),
    opaqueLoginStart: (masterKey) => call('opaqueLoginStart', [masterKey]),
    opaqueLoginFinish: (state, masterKey, response) =>
      call('opaqueLoginFinish', [state, masterKey, response]),
    verifyOpaque2ServerKey: (key, identityPublic) => call('verifyOpaque2ServerKey', [key, identityPublic]),
    opaque2RegisterStart: (authSecret, email, server) =>
      call('opaque2RegisterStart', [authSecret, email, server]),
    opaque2RegisterFinish: (state, authSecret, response) =>
      call('opaque2RegisterFinish', [state, authSecret, response]),
    opaque2LoginStart: (authSecret, email, server) => call('opaque2LoginStart', [authSecret, email, server]),
    opaque2LoginFinish: (state, authSecret, response) =>
      call('opaque2LoginFinish', [state, authSecret, response]),
    signInFinish: (protocol, state, secret, response) =>
      call('signInFinish', [protocol, state, secret, response]),
    signInDeviceMac: (session) => call('signInDeviceMac', [session]),
    signInIdentityOk: (session, identityPublic, mac) =>
      call('signInIdentityOk', [session, identityPublic, mac]),
    accountMoveBegin: (session, passwordKey, authSecret) =>
      call('accountMoveBegin', [session, passwordKey, authSecret]),
    accountMoveRegisterStart: (move, email, server) =>
      call('accountMoveRegisterStart', [move, email, server]),
    accountMoveRecord: (move, response, accountId) => call('accountMoveRecord', [move, response, accountId]),
    accountMoveTrial: (move, loginResponse) => call('accountMoveTrial', [move, loginResponse]),
    newSsoAccount: (accountId) => call('newSsoAccount', [accountId]),
    deviceCopySeal: (accountId, deviceId, keyVersion, tabId) =>
      call('deviceCopySeal', [accountId, deviceId, keyVersion, tabId]),
    deviceCopyOpen: (accountId, deviceId, keyVersion, sealed, tabId) =>
      call('deviceCopyOpen', [accountId, deviceId, keyVersion, sealed, tabId]),
    deviceCopyReset: (tabId) => call('deviceCopyReset', [tabId]),
    tabSeal: (tabId, accountId, deviceId, data) => call('tabSeal', [tabId, accountId, deviceId, data]),
    tabOpen: (tabId, accountId, deviceId, sealed) => call('tabOpen', [tabId, accountId, deviceId, sealed]),
    rewrapRoot: (masterKey, exportKey) => call('rewrapRoot', [masterKey, exportKey]),
    unlock: (accountId, wrappedRootKey, masterKey, exportKey, options) =>
      call('unlock', [accountId, wrappedRootKey, masterKey, exportKey, options]),
    secretKeyV2Generate: () => call('secretKeyV2Generate', []),
    secretKeyV2Check: (text) => call('secretKeyV2Check', [text]),
    secretKeyV2Import: (text) => call('secretKeyV2Import', [text]),
    derive2skdAuthSecretV3: (passwordKey, secretKey, salt) =>
      call('derive2skdAuthSecretV3', [passwordKey, secretKey, salt]),
    newAccountSk2: (accountId, passwordKey, secretKey, exportKey) =>
      call('newAccountSk2', [accountId, passwordKey, secretKey, exportKey]),
    rewrapRootV3: (passwordKey, secretKey, exportKey) =>
      call('rewrapRootV3', [passwordKey, secretKey, exportKey]),
    unlockV3: (accountId, wrappedRootKey, passwordKey, secretKey, exportKey, options) =>
      call('unlockV3', [accountId, wrappedRootKey, passwordKey, secretKey, exportKey, options]),
    sealSecretKey: (secretKey) => call('sealSecretKey', [secretKey]),
    openSecretKey: (sealed) => call('openSecretKey', [sealed]),
    prfWrapRootV2: (prfOutput, credentialId, secretKey) =>
      call('prfWrapRootV2', [prfOutput, credentialId, secretKey]),
    prfOpenRootV2: (prfOutput, credentialId, secretKey, accountId, keyVersion, wrapped) =>
      call('prfOpenRootV2', [prfOutput, credentialId, secretKey, accountId, keyVersion, wrapped]),
    sealItem: (input) => call('sealItem', [input]),
    openItem: (input) => call('openItem', [input]),
    dpopProof: (htm, htu, nonce, accessToken) => call('dpopProof', [htm, htu, nonce, accessToken]),
    dpopSign: (htm, htu, nonce, accessToken, ask) => call('dpopSign', [htm, htu, nonce, accessToken, ask]),
    dpopForSignIn: () => call('dpopForSignIn', []),
    dpopRetire: (hash) => call('dpopRetire', [hash]),
    totpUri: (secret, options) => call('totpUri', [secret, options]),
    sendNewKey: () => call('sendNewKey', []),
    sealSend: (input) => call('sealSend', [input]),
    openSendPayload: (input) => call('openSendPayload', [input]),
    openSendMeta: (input) => call('openSendMeta', [input]),
    wrapSendKey: (id, linkKey) => call('wrapSendKey', [id, linkKey]),
    unwrapSendKey: (id, sealedKey) => call('unwrapSendKey', [id, sealedKey]),
    sendProof: (id, linkKey, password) => call('sendProof', [id, linkKey, password]),
    // The page's array is copied first: a transferred buffer is detached, and the caller still holds it.
    sealSendFile: (linkKey, bytes) => {
      const copy = bytes.slice();
      return call('sealSendFile', [linkKey, copy], [copy.buffer as ArrayBuffer]);
    },
    openSendFile: (linkKey, file) => {
      const copy = file.slice();
      return call('openSendFile', [linkKey, copy], [copy.buffer as ArrayBuffer]);
    },
    sendPasswordKey: (id, linkKey, password) => call('sendPasswordKey', [id, linkKey, password]),
    sendProofV2: (sendKey) => call('sendProofV2', [sendKey]),
    sealSendV2: (sendKey, input) => call('sealSendV2', [sendKey, input]),
    openSendPayloadV2: (sendKey, input) => call('openSendPayloadV2', [sendKey, input]),
    sealSendFileV2: (sendKey, linkKey, bytes) => {
      const copy = bytes.slice();
      return call('sealSendFileV2', [sendKey, linkKey, copy], [copy.buffer as ArrayBuffer]);
    },
    openSendFileV2: (sendKey, linkKey, file) => {
      const copy = file.slice();
      return call('openSendFileV2', [sendKey, linkKey, copy], [copy.buffer as ArrayBuffer]);
    },
    lock: () => call('lock', []),
    fingerprint: (publicBundle) => call('fingerprint', [publicBundle]),
    verifyBundle: (publicBundle, bundleSignature) =>
      call('verifyBundle', [publicBundle, bundleSignature]),
    ownFingerprint: () => call('ownFingerprint', []),
    ownKeyVersion: () => call('ownKeyVersion', []),
    release: (handle) => call('release', [handle]),
    dpopReset: () => call('dpopReset', []),
    sealRootKey: (recipientKx1, context, aad) => call('sealRootKey', [recipientKx1, context, aad]),
    sealEmergencyKey: (publicBundle, bundleSignature, granteeId) =>
      call('sealEmergencyKey', [publicBundle, bundleSignature, granteeId]),
    confirmationStatement: (facts) => call('confirmationStatement', [facts]),
    signStatement: (statement, context) => call('signStatement', [statement, context]),
    verifyConfirmation: (check) => call('verifyConfirmation', [check]),
    verifyKeyBox: (check) => call('verifyKeyBox', [check]),
    openEmergencyKey: (sealed, grantorBundle) => call('openEmergencyKey', [sealed, grantorBundle]),
    openEmergencyItem: (handle, input) => call('openEmergencyItem', [handle, input]),
    newSpace: (input) => call('newSpace', [input]),
    openSpace: (input) => call('openSpace', [input]),
    openCollection: (input) => call('openCollection', [input]),
    openName: (input) => call('openName', [input]),
    sealName: (input) => call('sealName', [input]),
    sealSpaceReport: (input) => call('sealSpaceReport', [input]),
    openSpaceReport: (input) => call('openSpaceReport', [input]),
    newCollection: (input) => call('newCollection', [input]),
    sealSpaceKeyTo: (input) => call('sealSpaceKeyTo', [input]),
    sealCollectionKeyTo: (input) => call('sealCollectionKeyTo', [input]),
    newDeviceKey: () => call('newDeviceKey', []),
    openApprovedKey: (deviceKey, accountId, requestId, sealed) =>
      call('openApprovedKey', [deviceKey, accountId, requestId, sealed]),
    prfOpenRoot: (prfOutput, credentialId, accountId, keyVersion, wrapped) =>
      call('prfOpenRoot', [prfOutput, credentialId, accountId, keyVersion, wrapped]),
    kitMake: () => call('kitMake', []),
    rotationStart: () => call('rotationStart', []),
    rotationResealItem: (input) => call('rotationResealItem', [input]),
    rotationResealSend: (input) => call('rotationResealSend', [input]),
    rotationWrapPassword: (masterKey, exportKey) =>
      call('rotationWrapPassword', [masterKey, exportKey]),
    rotationWrapPasswordV2: (passwordKey, secretKey, exportKey) =>
      call('rotationWrapPasswordV2', [passwordKey, secretKey, exportKey]),
    rotationPrfWrapV2: (prfOutput, credentialId, secretKey) =>
      call('rotationPrfWrapV2', [prfOutput, credentialId, secretKey]),
    rotationSignManifest: (manifest) => call('rotationSignManifest', [manifest]),
    rotationKitMake: () => call('rotationKitMake', []),
    rotationDeviceCopySeal: (accountId, deviceId, keyVersion, tabId) =>
      call('rotationDeviceCopySeal', [accountId, deviceId, keyVersion, tabId]),
    rotationSealRootKey: (recipientKx1, context, aad) =>
      call('rotationSealRootKey', [recipientKx1, context, aad]),
    rotationSealEmergencyKey: (publicBundle, bundleSignature, granteeId) =>
      call('rotationSealEmergencyKey', [publicBundle, bundleSignature, granteeId]),
    rotationCommit: () => call('rotationCommit', []),
    rotationResealLocal: (label, sealed) => call('rotationResealLocal', [label, sealed]),
    rotationAbort: () => call('rotationAbort', []),
    rotationWrapPasswordV3: (passwordKey, secretKey, exportKey) =>
      call('rotationWrapPasswordV3', [passwordKey, secretKey, exportKey]),
    rotationSecretKeyCopySeal: (secretKey) => call('rotationSecretKeyCopySeal', [secretKey]),
    previousKeysOpen: (sealed, previousKeyVersion) => call('previousKeysOpen', [sealed, previousKeyVersion]),
    previousKeysForget: () => call('previousKeysForget', []),
    buildRekey: (spaceId, at) => call('buildRekey', [spaceId, at]),
    ownExchangeKey: () => call('ownExchangeKey', []),
    kitReadPiece: (text) => call('kitReadPiece', [text]),
    kitCheckPieces: (pieces) => call('kitCheckPieces', [pieces]),
    kitOpenRoot: (pieces, kitId, accountId, keyVersion, wrapped) =>
      call('kitOpenRoot', [pieces, kitId, accountId, keyVersion, wrapped]),
    unlockWithRoot: (accountId, root, options) => call('unlockWithRoot', [accountId, root, options]),
    sealSpaceItem: (input) => call('sealSpaceItem', [input]),
    openSpaceItem: (input) => call('openSpaceItem', [input]),
    manifestSign: (manifest) => call('manifestSign', [manifest]),
    manifestVerifyOwn: (manifest, signature) => call('manifestVerifyOwn', [manifest, signature]),
    manifestVerify: (signerBundle, manifest, signature) =>
      call('manifestVerify', [signerBundle, manifest, signature]),
    itemWriteSign: (fields) => call('itemWriteSign', [fields]),
    itemWriteVerifyOwn: (fields, signature) => call('itemWriteVerifyOwn', [fields, signature]),
    itemWriteVerify: (signerBundle, fields, signature) =>
      call('itemWriteVerify', [signerBundle, fields, signature]),
    verifySpaceChain: (input) => call('verifySpaceChain', [input]),
    newChainedSpace: (input) => call('newChainedSpace', [input]),
    buildChainRecords: (input) => call('buildChainRecords', [input]),
    buildKeyReplacement: (input) => call('buildKeyReplacement', [input]),
    buildReseal: (input) => call('buildReseal', [input]),
    sealLocal: (label, text) => call('sealLocal', [label, text]),
    openLocal: (label, sealed) => call('openLocal', [label, sealed]),
    spaceChainView: (spaceId) => call('spaceChainView', [spaceId]),
    acceptFirstContact: (spaceId, on) => call('acceptFirstContact', [spaceId, on]),
    forgetSpaceChain: (spaceId) => call('forgetSpaceChain', [spaceId]),
    openChainKey: (input) => call('openChainKey', [input]),
  };
}

/** The web vault's crypto. Starts its worker on first use. */
export const crypto: CryptoApi = createCryptoClient(spawnCryptoWorker);
