# Klavidor Post-Breach Resilience Specification (v2)

> **Status:** Proposed Design Specification  
> **Date:** 2026-12-02  
> **Companion Plan:** [kemlock-resilience-plan-2026-12-02.md](../../kemlock-resilience-plan-2026-12-02.md)  
> **Builds on:** [crypto.md](./crypto.md)
>
> **Secret Keys:** every new account, the first admin, and a first password on an account without one
> have a Secret Key, made on the device: the server refuses them without it. An account made before
> that has none until its owner adds one (3.7), and the guarantees below that rest on a Secret Key
> (the `v2` column of the threat model) do not hold for it until then.

---

## 1. Purpose & Motivation

The November 2026 1Password security incident demonstrated a realistic, high-impact adversary class for zero-knowledge password managers: **compromise of corporate source control / CI-CD leading to malicious code execution inside backend services**, exposing authentication metadata (SRP parameters) and account records.

Klavidor's existing `v1` architecture ([crypto.md](./crypto.md)) already outperforms classic SRP-only designs against a **database-only breach**:

- Accounts use **OPAQUE-3DH (RFC 9807)** (`kemlock-crypto/src/opaque.rs`, `kemlock-core/lib/crypto/opaque/`) with **Argon2id** (`m = 65536` KiB, `t = 3`, `p = 4`), so the master password never crosses the wire.
- `wrappedRootKey` is encrypted under `HKDF(masterKey || OPAQUE_export_key)` (`password_wrap.dart`), so a database dump without `OpaqueServer`'s OPRF secret cannot even test password guesses offline.
- Vault items (`kem1`), the 2-of-3 Shamir Recovery Kit, Passkey PRF wraps, and trusted-device copies are decrypted exclusively client-side from the 64-byte `rootKey`.

However, under a **1Password-style backend code-execution / memory+DB compromise — or worse** — three concrete weaknesses remain in `v1`:

1. **Master-password-only entropy (`v1`):** If an attacker steals *both* the database (`opaque_record`, `kdf_salt`, `wrapped_root_key`) *and* the live server's `OpaqueServer` (`ServerSetup` OPRF private seed in `kemlock-server/src/keys.rs`), OPAQUE's OPRF rate-limiting is bypassed. The attacker can run an offline dictionary/brute-force attack against `Argon2id(password, salt)`, recover `masterKey` and `exportKey`, and unwrap `rootKey`.
2. **Single global `OpaqueServer` key:** `load_opaque_server` loads one static `ServerSetup` for the entire server. Compromising that key compromises the OPRF seed for every user on the instance, with no built-in epoch rotation or process/HSM isolation.
3. **Server-served Web Vault (`kemlock-server/web`):** If CI/CD or backend code is compromised, malicious JavaScript served to web-vault users can exfiltrate plaintext passwords or `rootKey` before OPAQUE runs.

This specification defines **Klavidor Resilience v2** to ensure user passwords and vaults remain mathematically immune even under full backend, database, key-store, and TLS compromise.

---

## 2. Threat Model & Security Goals

### 2.1 Adversary Classes

| ID | Adversary Capability | `v1` Exposure | `v2` Target Guarantee |
| --- | --- | --- | --- |
| **T1** | **Database-only dump** (`users`, `items`, `recovery_kits`, backups) | Safe (OPAQUE OPRF secret missing) | Safe (OPAQUE OPRF + 2SKD) |
| **T2** | **1Password-style full backend compromise** (malicious backend code, live memory dump, DB + `ServerSeal` + `OpaqueServer` OPRF key + TLS private key) | **Vulnerable:** offline Argon2id cracking of weak/medium master passwords | **Immune:** `2^128` offline work factor via 2SKD; OPRF key isolated/rotatable |
| **T3** | **Malicious Web Vault JS delivery** via compromised backend/CI-CD | **Vulnerable** for browser web-vault users | **Mitigated:** signed/SRI-pinned static web origin, reproducible builds, optional "Native/Extension-only" account policy |
| **T4** | **Active MitM / Downgrade server** attempting to force `v1` password-only or weak KDF parameters | Partial (`opaqueSeen` pins OPAQUE; `checkArgon2Bounds` checks bounds) | **Immune:** client-side pinning of `secretKeyVersion`; strict KDF floors |
| **T5** | **Post-compromise recovery** after suspected server key exposure | No OPRF rotation mechanism | **Supported:** zero-downtime `opaque_epoch` rotation + optional Secret Key rotation without touching vault items |
| **T6** | **User device loss / password loss** | 2-of-3 Recovery Kit, Passkey PRF, device approval | Preserved: Secret Key is included in Emergency Sheet; Recovery Kit & Passkey PRF remain independent unlock paths |

### 2.2 Non-Goals

- Protecting a user whose **local device OS/runtime** is actively compromised with keyloggers or memory scrapers while the vault is unlocked.

---

## 3. Pillar 1: 2SKD — Client-Side Secret Key (`sk2` & the `v3` password wrap)

### 3.1 Design Overview

Two-Secret Key Derivation (2SKD) combines a user-memorized **Master Password** with a high-entropy, client-generated **Secret Key** (`secretKey`, 256 bits) that **never leaves user devices unsealed**: the server never sees it, and stores at most a copy
sealed under the user key, which only an unlocked vault opens (3.6).

Both secrets are required to:
1. Complete the OPAQUE-3DH authentication handshake (`authSecret`), and
2. Unwrap `wrappedRootKey` (`wrapKey`).

### 3.2 Secret Key Generation & Human-Readable Format (`sk2`)

- **Raw key material:** `secretKey` = 32 bytes (256 bits) drawn from the platform CSPRNG (`OsRng` in Rust/WASM, `Random.secure()` in Dart).
- **Check tag:** 2 bytes = `SHA-256("kemlock/v3/sk-check" || secretKey)[0..2]` (16-bit integrity check to catch transcription typos locally before any network request).
- **Payload:** 34 bytes = `secretKey (32) || check (2)` = 272 bits.
- **Encoding:** Unpadded Crockford Base32 (alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, 5 bits/char -> 55 chars; the last char carries 3 zero padding bits, which MUST be 0 on decode).
- **Display format:** Version prefix `KL2` + 11 groups of 5 characters separated by `-` (69 characters):
  ```text
  KL2-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
  ```
- **Canonicalization on input:**
  1. Strip ASCII whitespace and `-`.
  2. Upper-case ASCII letters.
  3. Require exact length 58 chars and prefix `KL2`.
  4. On the remaining 55-character payload, map visually ambiguous characters (`I`/`L` -> `1`, `O` -> `0`), decode unpadded Crockford Base32, require the trailing padding bits == `0`, and verify the 16-bit `check` tag in constant time.
  5. Reject invalid keys locally with a deterministic `Sk2Problem` (`format` or `checksum`) before running Argon2id or contacting the server.

An account that added a Secret Key before `sk2` has a 128-bit one (`sk1`, `KL1-` and 29
characters, check domain `"kemlock/v2/sk-check"`). Clients still read and use it; nothing makes a
new one.

### 3.3 Key Derivation (`v3` 2SKD)

Given `password` (UTF-8 of Unicode NFC), `salt` (16-byte server salt), `settings` (`m = 65536` KiB, `t = 3`, `p = 4`), and `secretKey` (32 bytes):

```text
passwordKey = Argon2id(
    password = UTF8(NFC(password)),
    salt     = salt (16),
    m        = settings.memoryKiB,
    t        = settings.iterations,
    p        = settings.parallelism,
    L        = 32
)

authSecret = HKDF-SHA512(
    ikm  = passwordKey (32) || secretKey (32),
    salt = salt (16),
    info = "kemlock/v3/2skd-auth",
    L    = 32
)
```

- **OPAQUE input:** `authSecret` (32 bytes) is passed as the password input to OPAQUE-3DH (`opaque1`, RFC 9807, context `"kemlock/v1/opaque"`). Because `authSecret` is 32 bytes just like `v1`'s `masterKey`, the OPAQUE wire format (`RegistrationRequest` 32B, `RegistrationUpload` 192B, `CredentialRequest` 96B, `CredentialResponse` 320B, `CredentialFinalization` 64B) is **unchanged**.
- **Root key password wrap (`v3`):**
  ```text
  wrapKey = HKDF-SHA512(
      ikm  = passwordKey (32) || secretKey (32) || exportKey (64),
      salt = absent,
      info = "kemlock/v3/password-wrap",
      L    = 32
  )
  aad     = "kemlock/v3/root-wrap" || account_id (16) || u32be(key_version)
  wrapped = AES-256-GCM(wrapKey, nonce (12), rootKey (64), aad)
  ```
  `wrapped` remains 92 bytes (`nonce (12) || ciphertext (64) || tag (16)`).
- **`sk1` accounts** derive the same way with their 16-byte key, `HKDF-SHA256` and the
  `kemlock/v2/` labels.
- **Wiping:** `passwordKey`, `authSecret`, `wrapKey`, and intermediate HKDF buffers MUST be zeroed immediately after use (`Zeroizing` in Rust/WASM, `wipe()` in Dart). In `kemlock-wasm`, `secretKey` lives in a slot of the key worker and is never exposed to main-thread JS once imported/generated.

### 3.4 Versioning, Prelogin & Anti-Enumeration

Each user record stores `secret_key_version: u8`:
- `0`: no Secret Key (`masterKey` directly into OPAQUE, `"kemlock/v1/password-wrap"`).
- `1`: a 128-bit Secret Key (`sk1`). Nothing new makes one.
- `2`: a 256-bit Secret Key (`sk2`) and the `v3` derivations. New accounts and first passwords use it.

**Prelogin response (`POST /kem/v1/auth/prelogin`):**
```json
{
  "kdf": {
    "memoryKib": 65536,
    "iterations": 3,
    "parallelism": 4,
    "salt": "<16B base64url>"
  },
  "secretKeyVersion": 0,
  "opaqueEpoch": 1,
  "authProtocolVersion": 1
}
```

**Every email is answered alike:** `secretKeyVersion: 0`, `authProtocolVersion: 1` and the active
epoch, beside the account's own `kdf` or, for an email with none, one derived from an HMAC of the
email. The version an account really has is told only to its own signed-in sessions
(`GET /kem/v1/account/profile`).

### 3.5 The client decides

A client never takes the version to derive from prelogin. It decides from what it holds: a Secret
Key kept for this server and email, or one the person types. A device that has used a Secret Key for
an account refuses to sign in to it without one (`KmSignInIssue.downgrade`), before deriving
anything from the password. A failed sign-in with no Secret Key held says that the password is wrong
or that the account has a Secret Key.

### 3.6 Secret Key Storage, Sync & Recovery

- **Trusted devices:** Once signed in, the device stores `secretKey` in OS secure storage (iOS Keychain / Android Keystore / OS keychain / encrypted browser extension storage) scoped to `(server, userId)`, so routine unlocks do not re-prompt for the Secret Key.
- **New device sign-in:**
  - *Option A (Manual / QR):* User enters or scans `KL2-...` from their Emergency Sheet or an existing signed-in device.
  - *Option B (Device Approval):* Existing `kx1` device-approval flow can optionally transfer `secretKey` alongside `rootKey` inside the authenticated sealed box (or continue transferring `rootKey` directly without needing `secretKey` for that session).
- **Copy for the person's other devices:** a client stores `sealedSecretKey`, the Secret Key under
  AES-256-GCM with a key derived from the user key (60 bytes, [crypto.md](./crypto.md)). It sends it
  with `register/finish`, a password or first password, a change of address or a replacement of the
  vault key, or alone with `PUT /kem/v1/account/secret-key`. Replacing a stored copy takes the same
  proof as erasing the account. `GET /kem/v1/account/keys` answers it to a signed-in session while it
  matches the account's key version. A password write that changes `secretKeyVersion` without a new
  copy drops the old one.
- **Emergency Sheet & Recovery Kit:**
  - On registration (or 2SKD enrolment), clients generate a printable/PDF **Emergency Sheet** containing the server URL, email, `KL2-...` Secret Key (text + QR), and space/guidance for the 2-of-3 Recovery Kit shares.
  - The 2-of-3 **Recovery Kit** ([recovery_kit.rs](../crates/kemlock-api-kem/src/routes/recovery_kit.rs)) wraps `rootKey` directly and remains an independent unlock path if a user loses *either* their Master Password or their Secret Key. After recovering `rootKey` via the Recovery Kit (or Passkey PRF), the user can set a fresh password via `PUT /kem/v1/account/password`, with a first Secret Key if the account had none. A lost Secret Key of an account that has one is replaced as in 3.7.

### 3.7 Adding and Replacing a Secret Key

- **Adding the first one (`0 -> 2`):** `PUT /kem/v1/account/password`. The client verifies the
  current password with OPAQUE, makes a `secretKey`, computes the `v3` `authSecret`, a new
  `RegistrationUpload` and a `v3` `wrappedRootKey` over the *same* `rootKey`, and the server stores
  them in one write.
- **Replacing one:** only together with the vault key, at `POST /kem/v1/account/rotation`, which
  takes the new password records and the new sealed copy with the new key version. A password change
  keeps the Secret Key the account has; the clients never put a new one in it.
- **The version never goes down:** a password or address write with a lower `secretKeyVersion` than
  the account's is `400 invalid-request`.

### 3.8 Requiring a Secret Key

The server binary always requires one for a new account and for a first password:
`/kem/v1/accounts/register/finish` and `/kem/v1/account/password/first` answer `400`,
`secret-key-required`, to `secretKeyVersion: 0`. There is no setting that turns this off, and the old
`KEMLOCK_REQUIRE_2SKD` is ignored with a warning. Accounts made before keep working without one.

---

## 4. Pillar 2: OPRF Key Isolation & Epoch Rotation

### 4.1 Versioned OPRF Epochs (`opaque_epochs`)

Replace the single static `OpaqueServer` file loaded by `load_opaque_server` (`kemlock-server/src/keys.rs`) with a versioned key ring:

- **`opaque_epochs` table (or sealed keyring):**
  - `epoch: u32` (monotonic, starting at `1`)
  - `status: 'active' | 'retiring' | 'retired'`
  - `sealed_setup: Vec<u8>` (128-byte `ServerSetup` sealed under `ServerSeal` with purpose `"opaque-setup-v2"` + `u32be(epoch)`)
  - `created_at`, `retired_at`
- **`users.opaque_epoch: u32`** (default `1` for existing accounts).
- **Registration:** Always uses the single `active` epoch.
- **Login:** Uses `users.opaque_epoch` (or `active` epoch for unknown accounts, preserving constant-shape fake responses).
- **Zero-downtime lazy migration:**
  - When a user completes OPAQUE login under a `retiring` epoch `E_old`, `opaqueFinish` returns `"rekeyOpaqueEpoch": E_new`.
  - The client (which still holds `authSecret` in memory/WASM during sign-in) immediately runs a background OPAQUE registration against `E_new` via `POST /kem/v1/account/opaque-epoch/start` & `PUT /kem/v1/account/opaque-epoch/finish` (also re-wrapping `wrappedRootKey` under the new `exportKey`), updating `users.opaque_epoch = E_new`.
  - Once no active accounts remain on `E_old` (or after an admin-configured expiry), `E_old`'s `sealed_setup` is cryptographically erased.

### 4.2 Isolated OPRF Signer Boundary (`OprfSigner` Trait)

Define an async `OprfSigner` port in `kemlock-app` / `kemlock-crypto`:

```rust
#[async_trait]
pub trait OprfSigner: Send + Sync {
    async fn active_epoch(&self) -> Result<u32, CryptoError>;
    async fn registration_response(
        &self,
        epoch: u32,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;
    async fn login_start(
        &self,
        epoch: u32,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError>;
}
```

- **Default implementation (`LocalOprfSigner`):** Holds the sealed keyring in-process (drop-in replacement for `ServerCrypto`).
- **Hardened deployment (`RemoteOprfSigner`):** Runs as a minimal, zero-DB, mTLS-authenticated sidecar or HSM/KMS enclave with strict per-identity rate limiting. Even if the main `kemlock-server` API process is compromised (RCE / memory dump), the attacker cannot extract the OPRF private seed.

---

## 5. Pillar 3: Web Vault Integrity & CI/CD Supply-Chain Hardening

Because the November 2026 1Password breach entered via a **compromised GitHub account + CI/CD pipeline**, cryptographic protocol upgrades must be paired with delivery integrity:

1. **Web Vault Origin & Deployment Isolation:**
   - Build `kemlock-server/web` as an immutable, versioned static bundle with a detached signature (`web-manifest.json` + Ed25519/cosign signature verified against pinned release public keys).
   - Serve static assets with **Subresource Integrity (`integrity="sha384-..."`)** on all `<script>` and WASM loaders and a strict CSP (`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; frame-ancestors 'none'`).
   - Support hosting the Web Vault on a separate read-only CDN/origin from the API server so backend RCE cannot mutate served JS.
2. **High-Security Account / Org Policy (`disable_web_vault`):**
   - Allow users and Space/Org admins to set `allow_web_vault = false`, restricting vault decryption to signed native apps (`kemlock` mobile/desktop) and signed browser extensions (`kemlock-browser`).
3. **CI/CD & Release Provenance:**
   - Require hardware-backed SSH/GPG commit signing (FIDO2/YubiKey) and 2-person approval on release branches and workflow files (`.github/workflows/*`).
   - Publish SLSA Level 3 provenance attestations + reproducible build checksums for `kemlock-server`, `kemlock-wasm`, `kemlock-browser`, and mobile binaries.
   - Separate CI tokens for backend container builds vs. client/extension release signing.

---

## 6. Pillar 4: Passwordless / Passkey PRF Primary Unlock

Klavidor already implements Passkey PRF root-key wrapping (`openWithPrf` in `km_signin.dart`, `kemlock-wasm/src/prf.rs`) and passwordless accounts ([crypto.md](./crypto.md#L382) "Keys of an account that has no password").

To reduce password attack surface even further:
- Promote **Passkey + PRF** as the recommended primary sign-in & unlock method (with 2-of-3 Recovery Kit as offline backup).
- Provide a guided flow to **remove the master password** (`DELETE /kem/v1/account/password`, requiring at least 2 registered PRF-capable passkeys + a verified Recovery Kit) so no password-derived wrap or OPAQUE record exists on the server at all.

A new passkey wrap is version 2 only ([crypto.md](./crypto.md)): the server refuses a new one of
version 1 and tells a signed-in device the version of each, so the device replaces an old one right
after it opens the vault. It refuses a passkey answer that carries the PRF output. A first
Recovery Kit is made with a fresh proof.

---

## 7. Security Invariants & Test Vectors

All implementations (`kemlock-crypto`, `kemlock-wasm`, `kemlock-core`) MUST share deterministic test vectors in `vectors/`:

1. **`sk2.json`** (and `sk1.json`): Raw keys -> formatted `KL2-...` (`KL1-...`) strings, canonicalization edge cases (lowercase, spaces, `I`/`L`/`O` substitution), invalid checksums, non-zero padding bit rejection.
2. **`2skd-wrap-v3.json`** (and `2skd-wrap.json` for `sk1`): Known `(password, salt, settings, secretKey, exportKey, accountId, keyVersion, rootKey, nonce)` -> exact `passwordKey`, `authSecret`, `wrapKey`, and 92-byte `wrappedRootKey`.
3. **`2skd-opaque.json`:** End-to-end OPAQUE-3DH registration & login using `authSecret`, verifying cross-implementation parity between Rust (`kemlock-crypto` / `kemlock-wasm`) and Dart (`kemlock-core`).
4. **Negative invariants:**
   - Wrong `secretKey` with right `password` MUST fail OPAQUE authentication and MUST fail `unwrapRootWithPasswordV2`.
   - Right `secretKey` with wrong `password` MUST fail both.
   - `v1` wrap key MUST NOT open a `v2` `wrappedRootKey` (distinct `info` and `aad`).
   - Prelogin MUST give every email the same `secretKeyVersion`, `authProtocolVersion` and `opaqueEpoch`.
   - Downgrade from `secretKeyVersion = 1` to `0` MUST be rejected by both server and pinned clients.

---

## 8. Sign-ins, approvals and sessions

A session token alone, taken from a device or a page, must not be enough to widen who gets into an
account:

- Approving a new device, making the first Recovery Kit, turning the web vault or sign-in requests
  back on, removing a single sign-on link and confirming an emergency contact (not yet asked of the
  phone apps and the browser extension) each
  take a fresh proof: the password, the second step or a passkey, or for an account with none of
  these a sign-in of the last 10 minutes. A proof that is wrong, expired or used is
  `403 proof-refused`.
- An approved device of an account with a second step passes it before it gets tokens.
- Password sign-ins begun and not finished are counted per address over every source. Past a daily
  ceiling the owner and the admins are told and unknown sources wait in line; nothing is refused,
  so the count can't lock an owner out.
- An admin may set the longest a session lasts (`max_session_days`: off, 90 or 180 days).
- An admin with a second step confirms admin actions with it, not with the password alone.
- A new account or password can't use authentication protocol 2, which no client signs in with.
- The server signs the options its passkey page takes, and the page makes no credential from any
  other.
- A web page keeps its vault open across a reload only with a share the server holds for it, per
  device and session, for three minutes and one read.

