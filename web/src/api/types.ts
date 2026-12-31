// The JSON bodies of /kem/v1, as crates/kemlock-api-kem/src/dto.rs writes them. Every binary
// value is base64url without padding. src/api/wire.check.ts ties these to the generated OpenAPI
// types, so a changed route breaks `npm run gen:api` instead of a user.

export type SetupPhase = 'needs-admin' | 'pending' | 'complete';

export interface ConfigResponse {
  server: string;
  apiVersions: string[];
  version: string;
  /** The git commit the server was built from; absent when the build did not know it. */
  commit?: string | null;
  /** The SPDX identifier of the server's licence: `AGPL-3.0-only`. */
  license: string;
  /** Where the source of this exact version is offered (AGPL-3.0 section 13). */
  sourceUrl: string;
  serverId: string;
  domain: string;
  setup: SetupPhase;
  signupsAllowed: boolean;
  features: string[];
  /** The servers of the federated vaults asked about with `?vault=`. */
  vaults?: VaultServersDto[];
}

/** A federated vault's home, as `/config` gives it. */
export interface VaultServersDto {
  /** `user:<uuid>` or `space:<uuid>`. */
  vault: string;
  /** The home epoch, from 1: each promotion raises it by one. */
  epoch: number;
  servers: Array<{ serverId: string; address: string; identityKey: string; role: 'home' | 'replica' }>;
  /** The signed promotion record that made this epoch, base64url; null at epoch 1. */
  promotion?: string | null;
  /**
   * For a space: the key that verifies `promotion`, which is the home's unless the home has rotated
   * its key since it signed. Left out by a server that holds none, and by an older one.
   */
  promotionKey?: string | null;
  /**
   * For a space that moved more than once: the records before `promotion`, oldest first, each with
   * the server it made the home and that server's key, when the server still holds it.
   */
  earlierPromotions?: Array<{ promotion: string; serverId: string; identityKey?: string | null }>;
}

export interface SetupVerifyRequest {
  code: string;
}
export interface SetupVerifyResponse {
  grant: string;
  expiresIn: number;
}

export interface EmailRequest {
  email: string;
}

export interface KdfDto {
  memoryKib: number;
  iterations: number;
  parallelism: number;
  salt: string;
}

export interface PreloginResponse {
  kdf: KdfDto;
  secretKeyVersion?: number;
  opaqueEpoch?: number;
  authProtocolVersion?: number;
  oprfSuite?: number;
  serverIdentityPublic?: string | null;
  /** 2 where the server offers the combined sign-in; absent on older ones. */
  signIn?: number;
  /** The `opaque2` keys a sign-in tries, newest first. */
  serverKeys?: ServerKeyDto[];
}

export interface ServerKeyDto {
  epoch: number;
  kx1Public: string;
  signature: string;
}

/** One `opaque2` attempt of a combined sign-in: the members of a login request. */
export interface SignInAttempt {
  epoch: number;
  clientNonce: string;
  ctS: string;
  ephCPk: string;
  sealedOprfReq: string;
}

/** `POST /kem/v2/auth/sign-in/start`. */
export interface SignInStartRequest {
  email: string;
  opaque1Request: string;
  attempts: SignInAttempt[];
}

export interface SignInAnswer {
  epoch: number;
  serverNonce: string;
  ctE: string;
  ctC: string;
  sealedOprfAndEnvelope: string;
  serverMac: string;
}

export interface SignInStartResponse {
  loginState: string;
  opaque1Response?: string | null;
  answers: SignInAnswer[];
}

/** `POST /kem/v2/auth/sign-in/finish`. */
export interface SignInFinishRequest {
  email: string;
  loginState: string;
  protocol: 1 | 2;
  /** With protocol 2 only. */
  epoch?: number;
  finalization: string;
  deviceMac: string;
  device: DeviceDto;
}

/** `POST /kem/v2/auth/register/start`: an `opaque2` registration request. */
export interface RegisterStart2Request {
  email: string;
  epoch: number;
  request: string;
  setupGrant?: string | null;
  inviteToken?: string;
}

export interface RegisterStart2Response {
  epoch: number;
  response: string;
}

/** `POST /kem/v2/account/sign-in/start`: a move's first step. */
export interface MoveStartRequest {
  grant: string;
  request: string;
}

export interface MoveStartResponse {
  epoch: number;
  response: string;
  ticket: string;
}

/** `POST /kem/v2/account/sign-in/prove`: the new record, tried before it is stored. */
export interface MoveProveRequest {
  ticket: string;
  upload: string;
  wrappedRootKey: string;
  keyVersion: number;
  loginRequest: string;
  recordMac: string;
}

export interface MoveProveResponse {
  pending: string;
  loginResponse: string;
}

/** `POST /kem/v2/account/sign-in/commit`. */
export interface MoveCommitRequest {
  pending: string;
  finalization: string;
}

/** The server's proof of its identity key in a finish answer. */
export interface IdentityDto {
  publicKey: string;
  mac: string;
}

export interface MethodsResponse {
  methods: string[];
  /** The provider's name when an OpenID Connect provider is on for this email. */
  sso?: { providerName: string } | null;
}

export interface RegisterStartRequest {
  email: string;
  request: string;
  setupGrant?: string | null;
  /** The token of an invitation link; it must be for this email. */
  inviteToken?: string;
}
export interface RegisterStartResponse {
  response: string;
  /** The server key this answer was made under; sent back with the finish. */
  opaqueEpoch?: number;
}

export interface RegisterFinishRequest {
  userId: string;
  email: string;
  name?: string | null;
  upload: string;
  kdf: KdfDto;
  publicBundle: string;
  bundleSignature: string;
  sealedPrivateKeys: string;
  wrappedRootKey: string;
  setupGrant?: string | null;
  secretKeyVersion?: number;
  opaqueEpoch?: number;
  /** The Secret Key's copy for the person's other devices (`secret-key`). */
  sealedSecretKey?: string;
  /** The invitation token sent with the start; the server consumes it. */
  inviteToken?: string;
}
export interface RegisterFinishResponse {
  userId: string;
  admin: boolean;
  /** Present (true) when the address must be confirmed before the account can sign in. */
  emailConfirmationRequired?: boolean;
}

export interface OpaqueStartRequest {
  email: string;
  request: string;
}
export interface OpaqueStartResponse {
  response: string;
  loginState: string;
}

export type DeviceKind =
  | 'kemlock-android'
  | 'kemlock-ios'
  | 'kemlock-web'
  | 'kemlock-browser'
  | 'kemlock-cli'
  | 'amethystora'
  | 'other';

export interface DeviceDto {
  id?: string | null;
  name: string;
  kind?: DeviceKind | null;
  /** Only for a server that lists `client-features`. */
  clientFeatures?: string[];
}

export interface OpaqueFinishRequest {
  email: string;
  loginState: string;
  finalization: string;
  device: DeviceDto;
}

export interface TokenResponse {
  tokenType: 'DPoP';
  accessToken: string;
  expiresIn: number;
  refreshToken: string;
  refreshExpiresIn: number;
  userId: string;
  deviceId: string;
  admin: boolean;
  /** After a second step of a password sign-in: the account may move to `opaque2`. */
  moveGrant?: string | null;
}

export interface SignInResponse {
  status: 'signed_in' | 'two_factor_required';
  tokens?: TokenResponse | null;
  challenge?: string | null;
  methods?: string[] | null;
  rekeyOpaqueEpoch?: number | null;
  identity?: IdentityDto | null;
  moveGrant?: string | null;
}

export interface TwoFactorRequest {
  challenge: string;
  method: 'totp';
  code: string;
}

export interface RefreshRequest {
  grantType: 'refresh_token';
  refreshToken: string;
  /** Only for a server that lists `client-features`. */
  clientFeatures?: string[];
}

export interface TotpEnrolResponse {
  secret: string;
  uri: string;
}
export interface TotpConfirmRequest {
  code: string;
}

export interface ItemDto {
  id: string;
  /** `user:<uuid>` or `space:<uuid>`. */
  owner: string;
  kind: string;
  format: 'kem1';
  revision: number;
  keyVersion: number;
  /** Absent on a tombstone. */
  ciphertext?: string | null;
  /** Absent on a tombstone. */
  itemKey?: string | null;
  /** True on a tombstone, which carries no ciphertext or itemKey. */
  deleted?: boolean;
  /** The collection an item of a space is in: required to write one, absent for a vault's items. */
  collectionId?: string | null;
  /**
   * When the server recorded the deletion, RFC 3339 in UTC. Present on a tombstone only, set by
   * the server; it may be sent back unchanged and is ignored.
   */
  deletedAt?: string | null;
  /**
   * The account that wrote this revision and signed it (docs/crypto.md, "Signed item writes"): all
   * three members come together or not at all. The server stores and serves them; it never makes
   * one.
   */
  writer?: string | null;
  /** The key version of the writer's bundle that signed. */
  writerKeyVersion?: number | null;
  /** The writer's sig1 signature of the write, base64url. */
  writeSignature?: string | null;
}

export interface BatchWrite {
  expectedRevision?: number | null;
  item: ItemDto;
}
export interface BatchRequest {
  writes: BatchWrite[];
}
export interface BatchResponse {
  items: ItemDto[];
}

export interface SyncResponse {
  items: ItemDto[];
  cursor: string;
  more: boolean;
  /**
   * The versions two paired servers wrote apart, held beside an item's head, for the account's own
   * vault and its spaces (absent from older servers).
   */
  siblings?: Array<{ itemId: string; versions: ItemDto[] }>;
  /** On the last page, the changes other servers made that could not be kept; left out when none. */
  notKept?: NotKeptDto[];
}

/**
 * Changes a server made under keys that had been replaced: they open for nobody, and are listed for
 * 90 days.
 */
export interface NotKeptDto {
  serverId: string;
  address?: string | null;
  count: number;
  latest: string;
  /** Latest first, at most 100. */
  items: string[];
}

/**
 * `GET /kem/v1/account/keys` (crates/kemlock-api-kem/src/routes/contract.rs): the account's
 * wrapped and public key material, for a browser that has none of it yet.
 */
export interface AccountKeysResponse {
  keyVersion: number;
  kdf: KdfDto;
  /** The root key under the password wrap. */
  wrappedRootKey: string;
  /** The signed public-key bundle. */
  publicBundle: string;
  /** The `sig1` signature over the bundle. */
  bundleSignature: string;
  /** The exchange and signing private keys sealed under the user key. */
  sealedPrivateKeys: string;
  /** The account's Secret Key sealed under the user key, when the server holds a copy. */
  sealedSecretKey?: string | null;
  /** Present when the account has a password record, on a server that offers `opaque2`. */
  authProtocolVersion?: number | null;
  opaqueEpoch?: number | null;
}

/** An RFC 9457 problem. `type` is `urn:kemlock:problem:<slug>`. */
export interface ProblemBody {
  type: string;
  title: string;
  status: number;
  detail?: string;
  [extra: string]: unknown;
}
