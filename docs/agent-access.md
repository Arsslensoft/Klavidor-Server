# Klavidor Agent Access Specification (`agent1`, `ipc1`, `policy1`)

> **Status:** Draft Specification, **version 2** (post independent Security Red-Team, Performance/Systems, and UX/DX reviews; ready for Phase 1 prototypes and Phase 2 external cryptographic audit)  
> **Date:** 2026-12-27  
> **Licence:** Apache-2.0 (this specification, client SDKs, adapters, curated presets, and conformance test vectors). Runner, CLI/MCP server, app, and Klavidor Server implementations remain AGPL-3.0-only.  
> **Builds on:** [crypto.md](./crypto.md), [sig2-pq-spec.md](./sig2-pq-spec.md), [push-relay.md](./push-relay.md)

This document fixes every byte, state transition, HTTP route, local IPC frame, policy rule, and security invariant for **Klavidor Agent Access**. An implementation in Rust (`kemlock-crypto`, `klavidor-agentd`, `klavidor-agent-client`, `kemlock-server`), Dart/FFI (`kemlock-core`, Klavidor mobile app), TypeScript (`@klavidor/agent`), or Python (`klavidor-agent`) is compliant only if it passes all test vectors in Section 11 and enforces every `MUST` and `MUST NOT` rule below.

Change a wire format here only by allocating a new version byte or label. Released bytes never change.

---

## Table of Contents

1. [Scope, Conventions & Invariants](#1-scope-conventions--invariants)
2. [Cryptographic Suites, Labels & Constant-Size Envelopes](#2-cryptographic-suites-labels--constant-size-envelopes)
3. [Identities, Keys & Multi-Phone Approver Lifecycle](#3-identities-keys--multi-phone-approver-lifecycle)
4. [Pairing & Phone Enrollment Protocols (`agent1/pair`, `agent1/enroll-phone`)](#4-pairing--phone-enrollment-protocols-agent1pair-agent1enroll-phone)
5. [Execution Protocol (`agent1/exec`)](#5-execution-protocol-agent1exec)
6. [Klavidor Server HTTP & Push Contract (`/kem/v1/agents/*`)](#6-klavidor-server-http--push-contract-kemv1agents)
7. [Vault Storage & Declarative Policy Schema (`policy1`)](#7-vault-storage--declarative-policy-schema-policy1)
8. [Local IPC Protocol (`ipc1`) & SDK Contracts](#8-local-ipc-protocol-ipc1--sdk-contracts)
9. [Runner Execution Engine & Sandbox Invariants](#9-runner-execution-engine--sandbox-invariants)
10. [State Machines & Security Analysis](#10-state-machines--security-analysis)
11. [Test Vectors & Conformance Suite](#11-test-vectors--conformance-suite)

---

## 1. Scope, Conventions & Invariants

### 1.1 Architecture & Trust Boundaries

| Role | Component | Trust Assumption |
| --- | --- | --- |
| **Agent** | LLM runtime, script, MCP host, coding assistant | **Untrusted.** Treat as potentially compromised or prompt-injected. |
| **Runner** | `klavidor-agentd` service under its own OS user (`_klavidor-agent`) | **Trusted for active approved scope only.** Holds no vault secrets; holds only phone-signed zero-secret capability metadata and active in-memory session secrets, wiped on close/stop/expiry. |
| **Approver** | Klavidor mobile app on an enrolled phone | **Trusted.** Holds vault keys and hardware-backed biometric-gated approver keys. |
| **Server** | Klavidor Server (`/kem/v1/agents/*`) | **Untrusted relay.** Sees metadata (account, runner, timing, counts), never plaintexts, targets, or decisions. |

### 1.2 Notation & Encoding Conventions

These match [crypto.md](./crypto.md) verbatim:

- `‖` denotes byte concatenation.
- `u8`, `u16be`, `u32be`, `u64be` are unsigned big-endian integers; `i64be` is signed big-endian two's-complement (Unix timestamps in seconds, UTC).
- `lp(x)` is `u32be(len(x)) ‖ x` for variable-length byte slices `x`.
- `lp16(x)` is `u16be(len(x)) ‖ x` for bounded short slices (`len(x) <= 65535`).
- `vec(items)` is `u16be(count) ‖ item_0 ‖ ... ‖ item_{count-1}` unless noted otherwise.
- Labels in double quotes (e.g. `"agent-request"`) are raw ASCII bytes with no NUL terminator.
- UUIDs are **16 raw bytes** (RFC 9562) in binary structures and **lowercase hyphenated ASCII** in JSON.
- Binary values in JSON (where JSON is used) are **base64url without padding** (RFC 4648 §5). Decoders MUST reject `=`, `+`, `/`, and whitespace. Large fixed-size protocol envelopes on `/kem/v1/agents/*` use raw **`application/octet-stream`** to avoid +33% base64url bloat and TCP IW10 stalls.
- HKDF is `HKDF-SHA256` (RFC 5869); absent salt is 32 zero bytes.
- HMAC is `HMAC-SHA256` (RFC 2104); verification MUST use constant-time equality.
- AEAD is `AES-256-GCM` with 12-byte CSPRNG nonce and 16-byte tag: `nonce(12) ‖ ciphertext ‖ tag(16)` (`28 B` overhead).
- **Strict decoding rule:** Every decoder MUST validate exact lengths, version bytes, suite IDs, UTF-8 validity, non-zero padding rejection, and zero trailing bytes **before** acting on any field.

### 1.3 Security Classes

| Class Byte | Name | Plain-English Phone Banner | Guarantee |
| --- | --- | --- | --- |
| `0x01` | **Class A** (`phone_only`) | *"Key stays on this phone"* | Secret key never leaves the enrolled phone. Phone returns only a signature or WebAuthn assertion. Always **once** (no task duration). |
| `0x02` | **Class B** (`runner_scoped`) | *"Used on `<host>` — agent never sees key"* | Secret is held exclusively inside `klavidor-agentd`'s locked memory slab for the approved scope, budget, and duration (at most 3,600s), then zeroized. Never returned to the agent. |
| `0x03` | **Class C** (`program_shared`) | *"Shared with `<program>` — program can read key"* | Secret is injected into an isolated child process's environment or sealed `memfd`. Off by default, opt-in per item, requires transient distinct OS UID + non-agent-writable binary and folder + 2s deliberate-read guard on phone. |

### 1.4 Non-Negotiable Protocol Invariants

1. **Zero secrets in client SDKs:** No `ipc1` frame, MCP tool output, or error message ever contains a stored credential.
2. **Phone-only approval & vault-policy authority:** Only hardware-backed keys enrolled on phones can sign `AgentRelease`, `ApproverSet`, `CapabilityManifest`, or `agent-*` vault state. Account signing keys held by browser extensions or the web vault MUST be rejected for approvals and agent policy writes.
3. **Constant-size server envelopes:** Server-relayed requests (`16,384 B` padded body), releases (`32,768 B` padded plaintext), notices (`16,384 B` padded body), and runner controls (`8,192 B` padded plaintext) have exact constant wire sizes regardless of action kind, class, or approve/deny outcome.
4. **Action-bound WYSIWYS:** When `action_digest` is present in an `AgentRequest`, the runner MUST verify that the executed request (or snapshotted workspace/args) matches `action_digest` byte-for-byte before injecting any credential.
5. **Single-use & forward secrecy:** Ephemeral `kx1` release keys are generated per request and zeroized immediately upon unsealing, cancellation, or expiry (after transit grace). Both sides persist consumed `request_id`s and `control_id`s before acting.
6. **Monotonic revocation:** Removed phones and runners leave permanent tombstones in phone-signed state; restoring an older vault or server snapshot cannot resurrect them.

---

## 2. Cryptographic Suites, Labels & Constant-Size Envelopes

### 2.1 Suites & Mobile Performance Mandate

`kemlock-crypto` registers canonical numeric suite discriminants for `agent1` (also mirrored in [sig2-pq-spec.md](./sig2-pq-spec.md)):

| Field | Wire Byte | Suite | Public Key | Private Key / Seed | Output Size |
| --- | --- | --- | ---: | ---: | ---: |
| `KxSuite` | `0x01` | `kx1` (ML-KEM-1024 + X25519) | `1,600 B` | `96 B` | `1,600 B` ciphertext; `1,629 B` sealed-box overhead (`1 + 1600 + 12 + 16`) |
| `SigSuite` | `0x01` | `sig1` (ML-DSA-65 + Ed25519) | `1,984 B` | `64 B` | `3,373 B` signature |
| `SigSuite` | `0x02` | **`sig2` (ML-DSA-87 + Ed25519, default)** | `2,624 B` | `64 B` | `4,691 B` signature |

- `agent1` runner and approver keys MUST default to `SigSuite = 0x02` (`sig2`, NIST Category 5). Verifiers MUST dispatch on the explicit `sig_suite` byte, assert `outer.sig_suite == inner.sig_suite` wherever a suite byte appears in both wrapper and body, and enforce exact key/signature lengths plus the strict Ed25519 verification rule from [crypto.md](./crypto.md#ed25519-verification-rule).
- **Mobile implementation requirement:** Pure-Dart ML-DSA-87 / ML-KEM-1024 re-expands the polynomial matrices on every call and runs non-constant-time (~450–950 ms avg / 1–2 s p95 on mid-range Android, freezing the Flutter UI thread). Production mobile builds MUST call `kemlock-crypto` via native `dart:ffi` (`aws-lc-rs`, constant-time, <5–10 ms per approval). Until FFI lands in Phase 3, Dart prototypes MUST run all `agent1` PQ operations on a dedicated persistent background `Isolate` and cache expanded `MlKem1024` / `MlDsa87` keys in locked/zeroized memory during the unlocked session window.

### 2.2 Complete Domain Separation Registry

Primitive envelopes (`"kemlock/v1/seal"`, `"kemlock/v1/sig1"`, `"kemlock/v2/sig2"`) stay unchanged in `kemlock-crypto`. Every new context and hash label is registered here and MUST NOT be reused elsewhere:

| Kind | Context / Label | Used For |
| --- | --- | --- |
| `sig` context | `"agent-approver-set"` | Signing `ApproverSetBody` (`approver_sig`) |
| `sig` context | `"agent-enroll-phone"` | Signing phone-to-phone enrollment (`approver_sig` / candidate phone key) |
| `sig` context | `"agent-pair-phone"` | Signing `PhonePairInitBody` (`approver_sig`) |
| `sig` context | `"agent-pair-runner"` | Signing `RunnerPairCommitBody` (`runner_sig`) |
| `sig` context | `"agent-request"` | Signing `AgentRequestBody` (`runner_sig`) |
| `sig` context | `"agent-release"` | Signing `AgentReleaseBody` (`approver_sig`) |
| `sig` context | `"agent-notice"` | Signing `AgentNoticeBody` (`Cancel` / `Result` + `AuditReceipt` / `HumanRequired`, `runner_sig`) |
| `sig` context | `"agent-control-lease"` | Signing `RunnerControlBody` (`AgentStop` / `LeaseRefresh`, `lease_sig` or `approver_sig`) |
| `sig` context | `"agent-control-admin"` | Signing `RunnerControlBody` (`AgentUnpause`, `approver_sig` only) |
| `sig` context | `"agent-manifest"` | Signing `CapabilityManifestBody` (`approver_sig`) |
| `sig` context | `"agent-vault-state"` | Signing inner envelope of every `agent-*` `kem1` vault item (`approver_sig`) |
| `sig` context | `"agent-receipt-batch"` | Checkpoint-signing immutable batched `AuditReceipt` chunks (`approver_sig`) |
| `kx1` box context | `"agent-request-key"` | Wrapping 32 B symmetric request key to each enrolled phone |
| `kx1` box context | `"agent-release-box"` | Sealing 32,768 B padded `AgentRelease` to runner's one-time `kx1` key |
| `kx1` box context | `"agent-notice-key"` | Wrapping 32 B symmetric notice/result key to each enrolled phone |
| `kx1` box context | `"agent-control-box"` | Sealing 8,192 B padded `RunnerControl` to runner's static `kx1` key |
| `kx1` box context | `"agent-approver-box"` | Sealing `ApproverSetSigned` to runner's static `kx1` key |
| `kx1` box context | `"agent-manifest-box"` | Sealing `CapabilityManifestSigned` to runner's static `kx1` key |
| `AES-GCM` AAD prefix | `"klavidor/v1/agent-request-body"` | AAD for 16,384 B padded `AgentRequest` ciphertext |
| `AES-GCM` AAD prefix | `"klavidor/v1/agent-notice-body"` | AAD for 16,384 B padded `AgentNotice` ciphertext |
| `HKDF` info | `"klavidor/v1/agent-pair-keys"` | Deriving pairing MAC keys from `pairing_secret` |
| `HKDF` info | `"klavidor/v1/agent-enroll-keys"` | Deriving phone-to-phone enrollment MAC keys from `enroll_secret` |
| `SHA-256` prefix | `"klavidor/v1/agent-pair-id"` | Deriving `pairing_id` from `pairing_secret` |
| `SHA-256` prefix | `"klavidor/v1/agent-pair-poll"` | Deriving server-stored `poll_verifier` from `k_pair_poll` |
| `SHA-256` prefix | `"klavidor/v1/agent-pair-check"` | Deriving 10-digit mutual pairing confirmation code |
| `SHA-256` prefix | `"klavidor/v1/agent-pair-commit"` | Sequential Vaudenay SAS commitment for camera-less pairing |
| `SHA-256` prefix | `"klavidor/v1/agent-pair-words"` | 7-word EFF SAS derivation for camera-less pairing |
| `SHA-256` prefix | `"klavidor/v1/agent-runner-hash"` | Committing runner public keys + DPoP thumbprint in QR code |
| `SHA-256` prefix | `"klavidor/v1/agent-approver-hash"` | Committing candidate phone public keys in `agent1/enroll-phone` QR |
| `SHA-256` prefix | `"klavidor/v1/agent-wysiwys"` | Canonical `action_digest` for WYSIWYS approvals |
| `SHA-256` prefix | `"klavidor/v1/agent-profile-hash"` | Pinning canonical `agent-profile` manifest |
| `SHA-256` prefix | `"klavidor/v1/agent-receipt-chain"` | Chaining `AuditReceiptBody` digests |

### 2.3 Constant-Size Padding & Exact Wire Sizes

Every fixed-bucket payload is formatted as:

```text
SignedEnvelope               = u8(sig_suite) ‖ lp(signature) ‖ lp(Body)
padded(payload, BUCKET_SIZE) = u32be(len(payload)) ‖ payload ‖ zero_bytes(BUCKET_SIZE - 4 - len(payload))
```

Exact inner framing overhead for `sig2` (`4,691 B`): `4 (padded len) + 1 (sig_suite) + 4 (lp sig) + 4,691 (sig2) + 4 (lp body) = ` **`4,704 B`**.

Decoding MUST verify `len(buf) == BUCKET_SIZE`, parse `n = u32be(buf[0..4])`, enforce `1 <= n <= BUCKET_SIZE - 4`, and verify in constant time that every byte in `buf[4 + n .. BUCKET_SIZE]` is `0x00`.

| Envelope | Bucket (`BUCKET_SIZE`) | Inner `sig2` Overhead | Exact Usable Body Budget | Wire Ciphertext Size (`application/octet-stream`) |
| --- | ---: | ---: | ---: | ---: |
| `AgentRequest` (AES-GCM body + per-phone `kx1` key wraps) | `16,384 B` | `4,704 B` | **`11,680 B`** (fixed `1,798 B` + var caps ≤ `9,796 B` = `11,594 B` max — guaranteed fit) | **`16,412 B`** body + `1,661 B` per active phone (`kx1` key wrap) |
| `AgentRelease` (`kx1` sealed box to ephemeral key) | `32,768 B` | `4,704 B` | **`28,064 B`** (fixed `174 B` + policy ≤ `8,192 B` + payload ≤ `19,000 B` = `27,366 B` max) | **`34,397 B`** (`32,768 + 1,629`) — identical for Approve (A/B/C) and Deny |
| `AgentNotice` (`Cancel` / `Result` + receipt / `HumanRequired`) | `16,384 B` | `4,704 B` | **`11,680 B`** (single outer `sig2`; receipt body un-duplicated, optional inbox login ≤ `4,096 B`) | **`16,412 B`** body + `1,661 B` per active phone |
| `RunnerControl` (`AgentStop` / `LeaseRefresh` / `AgentUnpause`) | `8,192 B` | `4,704 B` | **`3,488 B`** | **`9,821 B`** (`8,192 + 1,629`) — Stop, LeaseRefresh and Unpause indistinguishable |

Administrative containers (rare, variable-length, sealed with `kx1` to the runner's static `runner_kx_pk`):
- **`ApproverSetBox`:** `kx1.Seal(runner_kx_pk, "agent-approver-box", aad = account_id ‖ runner_id ‖ u64be(approver_epoch), ApproverSetSigned)`, max **`65,536 B`**.
- **`CapabilityManifestBox`:** `kx1.Seal(runner_kx_pk, "agent-manifest-box", aad = account_id ‖ runner_id ‖ u64be(manifest_seq), CapabilityManifestSigned)`, max **`131,072 B`**.

---

## 3. Identities, Keys & Multi-Phone Approver Lifecycle

### 3.1 Approver Keys (Phone Only — Split Biometric vs Lease Key)

When a user enrolls a phone as an Approver in the Klavidor mobile app, it generates:
- `approver_id`: random UUIDv4 (16 B).
- `approver_sig`: **`sig2` key pair (`64 B` seed)** — **biometric-gated**. Sealed under hardware-backed biometric keys (iOS Secure Enclave `kSecAccessControlBiometryCurrentSet`, Android StrongBox/TEE `AUTH_BIOMETRIC_STRONG`). Signs `AgentRelease`, `ApproverSet`, `PhonePairInit`, `CapabilityManifest`, `AgentUnpause`, and `agent-*` vault state. Background/notification extensions MUST NOT access `approver_sig`.
  - **Single-use foreground TOTP standby exception:** When approving `0x04 browser_sign_in` for an item with TOTP configured, the screen explicitly discloses *"Includes 1 one-time 2FA code if requested (seed stays on phone)"*. The foregrounded biometric unlock session MAY remain open on a dedicated *"Standing by for 2FA…"* sheet for up to **60 seconds** to sign **at most one `0x05 totp_code`** bound to that exact `parent_request_id` without prompting for a second biometric scan (if the user backgrounds or locks the phone, fresh biometric is required).
- `lease_sig`: **`sig2` key pair (`64 B` seed)** — **app-unlock-gated (non-biometric)**. Stored in the device's hardware-backed keystore unlocked when the Klavidor app opens. Authorized **exclusively** for `"agent-control-lease"` (`LeaseRefresh` and `AgentStop`). A runner MUST reject `lease_sig` on any `AgentRelease`, `ApproverSet`, `CapabilityManifest`, or `AgentUnpause`.
- `approver_kx`: **`kx1` key pair (`96 B` seed)** — unlocked when the app opens to decrypt pending requests for human inspection before biometric approval.
- Browser extensions and the web vault MUST NOT hold approver keys.

### 3.2 `ApproverSet` Binary Format & Split-Brain Protection

Maximum active approvers per account: **`MAX_APPROVERS = 8`**. Maximum permanent tombstones: `256`.

```text
ApproverEntry =
    approver_id (16)
  ‖ device_id (16)                      // Klavidor Server authenticated mobile device UUID
  ‖ u8(sig_suite)                       // 0x02 (sig2)
  ‖ lp(approver_sig_pk)                 // 2,624 B (biometric-gated)
  ‖ lp(lease_sig_pk)                    // 2,624 B (non-biometric, lease/stop only)
  ‖ u8(kx_suite)                        // 0x01 (kx1)
  ‖ lp(approver_kx_pk)                  // 1,600 B
  ‖ lp16(device_label_utf8)             // 1..64 B printable UTF-8
  ‖ enrolled_at (i64be)

ApproverSetBody =
    u8(1)                               // version = 1
  ‖ u8(sig_suite)                       // MUST equal outer sig_suite
  ‖ account_id (16)
  ‖ u32be(account_key_version)
  ‖ u64be(approver_epoch)               // strictly consecutive: 1, 2, 3, ...
  ‖ prev_approver_set_hash (32)         // SHA-256(prev ApproverSetBody), or 32 zeros if epoch == 1
  ‖ signer_approver_id (16)             // MUST be active in epoch - 1 (or self if epoch == 1)
  ‖ vec(ApproverEntry)                  // 1..8 active approvers, sorted by approver_id ascending
  ‖ vec(revoked_approver_id (16))       // monotonic union of revoked approvers, sorted ascending
  ‖ issued_at (i64be)

ApproverSetSigned =
    u8(sig_suite)
  ‖ lp(signature)                       // approver_sig.sign("agent-approver-set", ApproverSetBody)
  ‖ lp(ApproverSetBody)
```

**Anti-split-brain & revocation rules:**
1. **Hash chain + server CAS:** Every epoch commits `prev_approver_set_hash`. Klavidor Server maintains an account-level `current_approver_epoch` and enforces atomic CAS (`new_epoch == current_approver_epoch + 1`, `caller.device_id` matches an active `ApproverEntry.device_id`, and `signature` verifies under the active `approver_sig_pk` of `signer_approver_id`). A revoked phone cannot race a higher epoch on an honest server.
2. **Runner verification:** A runner accepts an `ApproverSetBox` only if:
   - `account_id` and `account_key_version` match pinned state;
   - `approver_epoch == runner.pinned_epoch + 1` AND `prev_approver_set_hash == runner.pinned_set_hash` (multi-step updates are delivered as an ordered chain `[epoch+1, ..., current]` so the runner validates every link without gaps — preventing a revoked phone from leaping over its own revocation epoch even with a colluding server!);
   - `signer_approver_id` is active in the runner's current pinned set and `signature` verifies;
   - `revoked_approver_id` is a superset of the previous revoked set and disjoint from active approvers.
3. **Stale-runner detection:** Every `AgentRequestBody` carries `runner_approver_epoch`. If a phone sees `request.runner_approver_epoch < current_approver_epoch`, it MUST refuse to approve the request, push the missing `ApproverSetBox` chain to that runner, and prompt the runner to re-submit under the current epoch.
4. **Root-local recovery:** If a split-brain ever occurs on a compromised server, a host administrator can run `sudo klavidor-agent reset-approvers` and re-pair via QR code.
5. **Account key rotation & sole-phone loss:**
   - Note that recovering an account with the Recovery Kit / `sk2` ([crypto.md](./crypto.md#the-recovery-kit)) opens the **existing** root key at the **same** `account_key_version`.
   - Therefore, if a user loses their **only** enrolled phone, after recovering the account onto a replacement phone the app MUST guide them through **`POST /kem/v1/account/rotation`** (incrementing `account_key_version`).
   - `POST /kem/v1/account/rotation` MUST atomically revoke all `agent-runner` DPoP tokens and delete all pairing slots, open requests, releases, and runner inbox items in the **same database transaction** as installing the new root key. Runners then re-pair via QR (with a *"Replace Existing Runner"* migration flow so vault grants and profiles are preserved; §4.3).

### 3.3 Runner Identity, Keys & 7-Day Contact Lease

- Each runner generates `runner_id` (UUIDv4), `runner_sig` (`sig2`), `runner_kx` (`kx1`), and `runner_dpop` (ECDSA P-256 / ES256 or Ed25519 / EdDSA matching `dpop.rs`).
- Private seeds MUST be TPM 2.0 / chip-sealed where present, otherwise `0600 _klavidor-agent:_klavidor-agent`.
- **7-day phone contact lease (`MAX_LEASE_DURATION = 604,800s`):**
  - Refreshed by any valid phone-signed `AgentRelease`, `ApproverSetBox`, `CapabilityManifestBox`, or `RunnerControl(LeaseRefresh)` (signed by `lease_sig` automatically when the user opens Klavidor on their phone).
  - At Day 6 (24 hours before expiry), the desktop live pill shows a quiet heads-up badge (*"Open Klavidor on your phone to refresh Workstation"*).
  - Past 7 days, the runner refuses new requests with dedicated `ipc1` error **`lease_expired`** (never `runner_offline`) and may trigger a rate-limited (1/hour) `POST /kem/v1/agents/runner/lease-wake` silent nudge to wake the user's phone.

---

## 4. Pairing & Phone Enrollment Protocols (`agent1/pair`, `agent1/enroll-phone`)

### 4.1 Key Derivation from `pairing_secret`

```text
pairing_id    = SHA-256("klavidor/v1/agent-pair-id" ‖ pairing_secret (32))
k_pair_phone  = HKDF(pairing_secret, absent, "klavidor/v1/agent-pair-keys" ‖ "phone",  32)
k_pair_runner = HKDF(pairing_secret, absent, "klavidor/v1/agent-pair-keys" ‖ "runner", 32)
k_pair_poll   = HKDF(pairing_secret, absent, "klavidor/v1/agent-pair-keys" ‖ "poll",   32)
poll_verifier = SHA-256("klavidor/v1/agent-pair-poll" ‖ k_pair_poll)

runner_pk_hash = SHA-256(
    "klavidor/v1/agent-runner-hash"
  ‖ runner_id (16)
  ‖ u8(sig_suite) ‖ lp(runner_sig_pk)
  ‖ u8(kx_suite)  ‖ lp(runner_kx_pk)
  ‖ lp(dpop_jkt_ascii)
)
```

### 4.2 QR URI & Two-Phase TTL

On desktop, `klavidor-agent pair` elevates via Polkit (or `sudo` on headless hosts) and auto-detects the server URL from existing Klavidor desktop config (overridable with `--server`). The QR code carries:

```text
klavidor-agent://pair/v1?s=<url_encoded_https_server>&i=<b64u(pairing_id)>&h=<b64u(runner_pk_hash)>&k=<b64u(pairing_secret)>
```

- **Two-phase TTL:** The QR scan window is **180 seconds** from display (`qr_created_at`). Once the phone scans and calls `POST /kem/v1/agents/pair`, the slot TTL extends by **+120 seconds** (`min(phone_issued_at + 120, qr_created_at + 300)`), eliminating clock-origin races.
- If the user scans a QR on an account where Agent Access is not yet enabled, the phone app runs an **inline unified setup wizard**: fresh OPAQUE/WebAuthn re-auth → hardware approver enrollment → pairing confirmation → optional *"Create default agents (Claude Code / Local CLI)"* checkboxes — collapsing onboarding into a single guided phone flow.

### 4.3 Five-Step QR Handshake

1. **Runner starts locally** (admin/Polkit-gated), generates `pairing_secret`, shows QR + computer name.
2. **Phone scans QR**, checks `SHA-256("klavidor/v1/agent-pair-id" ‖ k) == i`, and warns *"Pair only if you just started pairing on this computer"*.
3. **Phone opens pairing slot** (`POST /kem/v1/agents/pair`):
   ```text
   PhonePairInitBody =
       u8(1)
     ‖ u8(sig_suite)
     ‖ lp16(server_origin_ascii)
     ‖ pairing_id (32)
     ‖ account_id (16)
     ‖ u32be(account_key_version)
     ‖ account_bundle_fingerprint (64)
     ‖ enrolling_approver_id (16)
     ‖ runner_pk_hash (32)
     ‖ lp(ApproverSetSigned)
     ‖ lp16(account_display_name)
     ‖ lp16(phone_display_name)
     ‖ issued_at (i64be)
     ‖ expires_at (i64be)

   phone_sig = approver_sig.sign("agent-pair-phone", PhonePairInitBody)
   phone_mac = HMAC-SHA256(k_pair_phone, lp(PhonePairInitBody) ‖ lp(phone_sig))
   ```
   Server stores `(pairing_id, account_id, poll_verifier, PhonePairInit, staged_runner_slot)` with TTL `expires_at`.
4. **Runner fetches and commits:**
   - `POST /kem/v1/agents/pair/{pairingId}/fetch` presenting `X-Klavidor-Pair-Poll: <b64u(k_pair_poll)>`. Server checks `SHA-256("klavidor/v1/agent-pair-poll" ‖ presented) == poll_verifier` in constant time.
   - Runner verifies `phone_mac`, `ApproverSetSigned`, `enrolling_approver_id` ∈ active set, `phone_sig`, `server_origin_ascii`, `runner_pk_hash`, and timestamps.
   - Runner builds `RunnerPairCommit`:
     ```text
     RunnerPairCommitBody =
         u8(1)
       ‖ u8(sig_suite)
       ‖ lp16(server_origin_ascii)
       ‖ pairing_id (32)
       ‖ account_id (16)
       ‖ runner_id (16)
       ‖ u8(sig_suite) ‖ lp(runner_sig_pk)
       ‖ u8(kx_suite)  ‖ lp(runner_kx_pk)
       ‖ lp(dpop_jwk_json)
       ‖ lp16(runner_hostname_utf8)
       ‖ lp16(os_summary_utf8)
       ‖ sha256(PhonePairInitBody) (32)
       ‖ issued_at (i64be)

     runner_sig = runner_sig.sign("agent-pair-runner", RunnerPairCommitBody)
     runner_mac = HMAC-SHA256(k_pair_runner, lp(RunnerPairCommitBody) ‖ lp(runner_sig))
     ```
   - Runner posts `RunnerPairCommit` to `POST /kem/v1/agents/pair/{pairingId}/commit` with **both** `X-Klavidor-Pair-Poll` and a valid DPoP proof (handling `DPoP-Nonce` per §6.2).
5. **Mutual confirmation, optional runner replacement & activation:**
   - Phone fetches `RunnerPairCommit`, verifies `runner_mac`, recomputes `runner_pk_hash` and asserts match with QR `h`, verifies `runner_sig` and `server_origin_ascii`.
   - Both screens display computer name, phone name, and the exact 10-digit check code:
     ```text
     h_check = SHA-256("klavidor/v1/agent-pair-check" ‖ lp(PhonePairInitBody) ‖ lp(RunnerPairCommitBody))
     code    = format!("{:010}", u64be(h_check[0..8]) % 10_000_000_000)
     ```
   - If the vault already has a revoked/previous runner (e.g. OS reinstall or recovery after phone loss), the phone offers **"Replace `<old runner>` (keeps existing agents, grants & profiles)"**, migrating policy references cleanly while keeping the old runner's keys permanently tombstoned.
   - Biometric confirm → phone calls `POST /kem/v1/agents/pair/{pairingId}/activate`, saves phone-signed `agent-runner` + initial `CapabilityManifestBox`. Runner calls `/claim` once (with `X-Klavidor-Pair-Poll` + DPoP) to receive `{runnerId, accessToken, expiresIn, refreshToken}`, pulls `CapabilityManifestBox`, prints ready-to-paste MCP/CLI commands, and wipes `pairing_secret`.

### 4.4 Camera-Less Pairing Fallback (Sequential Vaudenay SAS — 7 Words, ~90 Bits)

Parallel commit-reveal with persistent runner keys is vulnerable to a `2^32` GPU birthday MITM if the server aborts attempt 1 to harvest `runner_pk_hash`. Therefore camera-less pairing MUST use a **sequential Vaudenay SAS** with **300-second total TTL**:

1. Runner opens an unauthenticated session via `POST /kem/v1/agents/pair/sas/start` (rate-limited per IP; one IPv4 address or IPv6 /48 starts at most 10 sessions in the 300 s a session lives, since all accounts share one pool of them; returns `sas_id`) or phone initiates first via `POST /kem/v1/agents/pair/sas/commit`:
   - **Step A (Phone commits first):** Phone generates fresh 32 B CSPRNG `r_phone`, constructs `PhonePairInitBody` (with `pairing_id = sas_id`, `runner_pk_hash = zeros(32)`), signs `phone_sig`, and posts `C_phone = SHA-256("klavidor/v1/agent-pair-commit" ‖ lp(PhonePairInitBody) ‖ lp(phone_sig) ‖ r_phone)` to the server.
   - **Step B (Runner reveals after locking `C_phone`):** Runner fetches `C_phone` (server locks `C_phone` immutable!), generates fresh 32 B CSPRNG `r_runner`, builds `RunnerPairCommitBody` (committing `C_phone` in place of `sha256(PhonePairInitBody)`), signs `runner_sig`, and posts `(RunnerPairCommitBody, runner_sig, r_runner)` + DPoP proof.
   - **Step C (Phone opens `C_phone`):** Only after receiving `(RunnerPairCommitBody, runner_sig, r_runner)`, phone reveals `(PhonePairInitBody, phone_sig, r_phone)`. Runner verifies `SHA-256(... ) == C_phone` and `phone_sig`.
   - **Step D (7-word EFF SAS):** Both sides compute:
     ```text
     sas_hash = SHA-256("klavidor/v1/agent-pair-words"
                ‖ C_phone (32) ‖ r_phone (32) ‖ r_runner (32)
                ‖ lp(PhonePairInitBody) ‖ lp(RunnerPairCommitBody))
     ```
     Extract the **first 91 bits** (`7 × 13` bits, big-endian, **without** re-hashing `"kemlock approval v1"`) as 7 indexes `mod 7776` into EFF's large wordlist (`~90.4` bits entropy; immune to online/offline birthday search).
   - **Step E:** The person **types all 7 words** shown on the computer into the phone (with autocomplete from the EFF wordlist), then confirms with biometrics to activate.

### 4.5 Phone-to-Phone Approver Enrollment (`agent1/enroll-phone`)

Adding a second phone (or migrating to a new phone before wiping the old one) NEVER trusts the server to introduce keys:

1. **Candidate Phone (Phone 2)** signs in to Klavidor normally, generates hardware-backed `(approver_id_2, approver_sig_2, lease_sig_2, approver_kx_2)` and 32 B `enroll_secret`, computes:
   ```text
   enroll_id = SHA-256("klavidor/v1/agent-enroll-id" ‖ enroll_secret)
   pk_hash_2 = SHA-256("klavidor/v1/agent-approver-hash" ‖ approver_id_2 ‖ device_id_2
               ‖ u8(sig_suite) ‖ lp(approver_sig_pk_2) ‖ lp(lease_sig_pk_2)
               ‖ u8(kx_suite) ‖ lp(approver_kx_pk_2))
   ```
   and displays QR `klavidor-agent://enroll/v1?i=<b64u(enroll_id)>&h=<b64u(pk_hash_2)>&k=<b64u(enroll_secret)>` (180s TTL).
2. **Phone 2** uploads its `ApproverEntry` + self-signature (`approver_sig_2.sign("agent-enroll-phone", ...)` + `HMAC-SHA256(k_enroll, ...)`) to `POST /kem/v1/agents/approvers/enroll`.
3. **Existing Enrolled Phone (Phone 1)** scans QR, fetches Phone 2's entry via `GET /kem/v1/agents/approvers/enroll/{enrollId}`, verifies `HMAC`, `pk_hash_2 == h`, and self-signature, prompts for biometric confirmation (*"Add `<Phone 2>` as an approver?"*), builds `ApproverSet` `epoch + 1` (linking `prev_approver_set_hash`), signs with `approver_sig_1`, and submits `POST /kem/v1/agents/approvers` (with `ApproverSetBox`es sealed to every active runner).
4. Phone 2 receives the new `ApproverSet` via vault sync and is immediately active.

---

## 5. Execution Protocol (`agent1/exec`)

### 5.1 Action Kinds

| Byte | Name | Class Allowed | WYSIWYS `action_digest` | `action_payload_kind` |
| --- | --- | --- | --- | --- |
| `0x01` | `http_task` | B | Optional | `0x00` (none) |
| `0x02` | `http_once` (and inline WYSIWYS step-up) | B | **Required** | `0x00` (summary in `SummaryField`s) |
| `0x03` | `profile_run` | B or C | **Required** (task mode allowed for read-only Class B) | `0x01` (validated args JSON) |
| `0x04` | `browser_sign_in` | B | Optional | `0x00` |
| `0x05` | `totp_code` (sub-request under `0x04`) | B | **Required** | `0x02` (`sign_in_host`) |
| `0x06` | `passkey_assert` | A | **Required** | `0x03` (`origin ‖ rp_id ‖ challenge`) |
| `0x07` | `browser_create_login` | B | Optional | `0x04` (`target_signup_url`) |
| `0x08` | `ssh_login` | A | **Required** | `0x05` (`host_key_blob ‖ session_id ‖ username ‖ alg`) |
| `0x09` | `git_sign` | A | **Required** | `0x06` (`object_type ‖ sshsig_sha512_msg ‖ verified_summary`) |
| `0x0A` | `mtls_handshake` | A | **Required** | `0x07` (`peer_host ‖ peer_leaf_cert_der ‖ tls_sig_scheme ‖ transcript_hash`) |
| `0x0B` | `profile_pin` | Admin | **Required** | `0x08` (`canonical_profile_json` + diff summary) |

### 5.2 WYSIWYS Canonicalization (`action_digest`)

For `http_once` (`0x02`):
- **Excluded headers** (never hashed in `WysiwysHttp`): `host`, `authorization`, `proxy-authorization`, `connection`, `keep-alive`, `transfer-encoding`, `te`, `trailer`, `upgrade`, `accept-encoding`, `content-length`, and the grant's `authInjection.header`.
- Remaining headers are lowercased by name, trimmed of leading/trailing ASCII OWS (`0x20`/`0x09`) on value, and sorted lexicographically by **`(header_name_lower, header_value_trimmed)`**.
```text
WysiwysHttp =
    "klavidor/v1/agent-wysiwys" ‖ u8(0x02)
  ‖ lp(method_upper_ascii) ‖ lp("https") ‖ lp(host_lower_ascii) ‖ u16be(port)
  ‖ lp(normalized_path_and_query)
  ‖ vec(lp(header_name_lower) ‖ lp(header_value_trimmed))
  ‖ sha256(canonical_body_bytes) (32) ‖ u64be(len(canonical_body_bytes))
action_digest = SHA-256(WysiwysHttp)
```
All other WYSIWYS digests hash `"klavidor/v1/agent-wysiwys" ‖ u8(action_kind) ‖`:
- `0x03 profile_run`: `profile_manifest_hash(32) ‖ lp(canonical_args_json) ‖ lp(resolved_cwd_utf8) ‖ workspace_tree_hash(32)` (zeros if profile does not snapshot workspace).
- `0x05 totp_code`: `parent_request_id(16) ‖ lp(sign_in_host_lower)`.
- `0x06 passkey_assert`: `lp(origin_exact) ‖ lp(rp_id) ‖ lp(challenge)`.
- `0x08 ssh_login`: `lp(host_key_blob) ‖ lp(ssh_session_id) ‖ lp(username) ‖ lp(ssh_sig_alg)`.
- `0x09 git_sign`: `lp(object_type) ‖ lp(sshsig_namespace="git") ‖ sha512(git_object_bytes)(64)`. (Phone signs RFC-compatible `SSHSIG` with namespace `"git"` ONLY — NEVER raw SSH userauth blobs!)
- `0x0A mtls_handshake`: `lp(peer_host_lower) ‖ sha256(peer_leaf_cert_der)(32) ‖ u16be(tls_sig_scheme) ‖ lp(tls13_transcript_hash)`.
- `0x0B profile_pin`: `profile_manifest_hash(32) ‖ prev_profile_manifest_hash(32)`.

`SummaryField` rules: `0..8` pairs, printable UTF-8 only (no control/BiDi-override chars), `len(key) <= 64 B`, `len(value) <= 128 B`, and **total serialized `vec(SummaryField)` length `<= 960 B`**.

### 5.3 `AgentRequest` Wire Format (Fixed 16,384 B Body + Per-Phone `kx1` Key Wraps)

```text
AgentRequestBody =
    u8(1)                               // protocol version = 1
  ‖ u8(sig_suite)                       // MUST match outer sig_suite (0x02 default)
  ‖ lp16(server_origin_ascii)           // <= 255 B, exact https:// origin
  ‖ account_id (16)
  ‖ runner_id (16)
  ‖ agent_id (16)
  ‖ connection_id (16)
  ‖ request_id (16)                     // random UUIDv4, single-use
  ‖ u64be(runner_approver_epoch)        // runner's current pinned epoch (detects stale runners)
  ‖ u8(action_kind)                     // Section 5.1
  ‖ u8(flags)                           // bit 0: sandbox_verified, bit 1: raw_cdp_requested,
                                        // bit 2: wysiwys_present, bit 3: parent_request_present,
                                        // bit 4: inline_wysiwys_stepup
  ‖ optional_parent_request_id (16)     // all zeros if bit 3 == 0
  ‖ lp16(grant_handle_utf8)             // 1..128 B
  ‖ lp16(verified_target_utf8)          // 1..255 B
  ‖ profile_or_policy_hash (32)
  ‖ action_digest (32)                  // Section 5.2, or zeros if bit 2 == 0
  ‖ vec(SummaryField)                   // total serialized <= 960 B
  ‖ u32be(requested_duration_sec)       // 0 for once; <= 3600
  ‖ u8(one_time_kx_suite)               // 0x01 (kx1)
  ‖ lp(one_time_kx1_public_key)         // 1,600 B
  ‖ created_at (i64be)
  ‖ expires_at (i64be)                  // created_at + requestTtlSec (default 300, max 900)
  ‖ lp16(agent_reason_utf8)             // <= 120 BYTES printable UTF-8 (sanitized, no BiDi controls)
  ‖ lp16(self_reported_run_id)          // <= 64 B (untrusted trace metadata)
  ‖ u8(action_payload_kind)             // Section 5.1
  ‖ lp(action_payload_bytes)            // <= 8,000 B

AgentRequestSigned = u8(sig_suite) ‖ lp(runner_sig) ‖ lp(AgentRequestBody)
request_plaintext  = padded(AgentRequestSigned, 16384)
```

**Hybrid wrap sealing:**
1. Generate random `req_key (32 B)` and 12 B nonce.
2. `aad_body = "klavidor/v1/agent-request-body" ‖ account_id(16) ‖ runner_id(16) ‖ request_id(16)`.
3. `body_ct = AES-256-GCM(req_key, nonce, request_plaintext, aad_body)` — **exact `16,412 B`**.
4. For each active `approver` in pinned `ApproverSet`:
   `key_box = kx1.Seal(approver.kx1_pk, "agent-request-key", aad = account_id ‖ runner_id ‖ request_id ‖ approver.approver_id ‖ sha256(body_ct), req_key)` — **exact `1,661 B`**.
5. Zeroize `req_key`. Keep `one_time_kx1_private_key` in the runner's locked slab until release, cancel, or `expires_at + 15s` (transit grace).

### 5.4 `AgentRelease` Wire Format (Fixed 32,768 B Plaintext → 34,397 B `kx1` Box)

The phone stops offering Approve at `request.expires_at - 10s` (preventing near-expiry transit races).

```text
AgentReleaseBody =
    u8(1)
  ‖ u8(sig_suite)                       // MUST match outer sig_suite
  ‖ request_body_hash (32)              // SHA-256(AgentRequestBody)
  ‖ account_id (16)
  ‖ runner_id (16)
  ‖ request_id (16)
  ‖ approver_id (16)
  ‖ u64be(approver_epoch)
  ‖ u8(decision)                        // 0x00 = deny, 0x01 = approve, 0x02 = deny_and_pause_10m
  ‖ u8(security_class)                  // 0x00 if deny; else 0x01 (A), 0x02 (B), 0x03 (C)
  ‖ item_id (16)                        // vault item UUID (zeros if deny / profile_pin)
  ‖ action_digest_bound (32)            // MUST equal request.action_digest when wysiwys_present
  ‖ u8(narrowed_flags)                  // bit 0: downgraded_to_once, bit 1: raw_cdp_granted,
                                        // bit 2: wipe_on_lock, bit 3: pinned_local_allowed,
                                        // bit 4: downgraded_to_read_only
  ‖ issued_at (i64be)
  ‖ expires_at (i64be)                  // 0 for deny & Class A; issued_at + approved_dur for Class B/C
  ‖ lp(narrowed_policy_json_utf8)       // <= 8,192 B NarrowedScope JSON (empty if deny / Class A)
  ‖ u8(payload_kind)                    // Section 5.4 table
  ‖ lp(payload_bytes)                   // <= 19,000 B (empty if deny)

AgentReleaseSigned = u8(sig_suite) ‖ lp(approver_sig) ‖ lp(AgentReleaseBody)
release_plaintext  = padded(AgentReleaseSigned, 32768)
release_box        = kx1.Seal(
    request.one_time_kx1_public_key,
    context   = "agent-release-box",
    aad       = account_id(16) ‖ runner_id(16) ‖ request_id(16),
    plaintext = release_plaintext
)                                       // EXACTLY 34,397 B for every decision & class
```

**`payload_kind` variants:** `0x00` `empty_deny`, `0x01` `http_secret`, `0x02` `browser_login` (never includes TOTP seed), `0x03` `totp_code` (capped at ≤1 per foreground session / ≤2 total within 120s of a pre-handover `0x04`), `0x04` `passkey_assertion`, `0x05` `ssh_signature`, `0x06` `git_signature` (`SSHSIG` `"git"` only), `0x07` `mtls_cert_verify`, `0x08` `profile_secrets`, `0x09` `profile_pin_ack`.

**Runner verification rules (exact, branched by decision & class):**
1. Verify `len(release_box) == 34,397`. Open with `one_time_kx1_private_key`; **immediately zeroize `one_time_kx1_private_key`**.
2. Unpad strictly, assert `outer.sig_suite == inner.sig_suite`, verify `approver_id` is active in pinned `ApproverSet` (signed by `approver_sig_pk`, NEVER `lease_sig_pk`), and `approver_epoch == runner.pinned_epoch`.
3. Assert `request_body_hash`, `account_id`, `runner_id`, `request_id` match; persist `request_id` to consumed-ID store before acting.
4. Check timestamps: `request.created_at - 60 <= issued_at <= request.expires_at + 60`, and `now <= request.expires_at + 15` (transit grace).
   - If `decision != 0x01` OR `security_class == 0x01` (Class A): MUST have `expires_at == 0`.
   - If `decision == 0x01` AND `security_class ∈ {0x02, 0x03}`: MUST have `issued_at < expires_at <= issued_at + 3600`, and if `requested_duration_sec > 0`, `expires_at - issued_at <= requested_duration_sec`.
5. **Cross-field consistency matrix:**
   - `raw_cdp_granted == 1` ONLY if `request.flags.raw_cdp_requested == 1` AND `action_kind == 0x04`.
   - `downgraded_to_once == 1` forces `NarrowedScope.budgets.maxCalls = 1`.
   - `downgraded_to_read_only == 1` forces `NarrowedScope.budgets.maxWrites = 0` and strips all non-`GET`/`HEAD` REST rules and all GraphQL mutations.
   - `action_kind`, `security_class`, and `payload_kind` MUST match the §5.1 / §5.4 matrix; `action_digest_bound` MUST equal `request.action_digest` whenever `wysiwys_present == 1`.
   - If `decision == 0x02` (`deny_and_pause_10m`), pause `agent_id` for 600s; if `decision == 0x00` (`deny`), return `denied` and increment rapid-denial streak (auto-pause 600s only on 3 rapid denials within 120s, immediately clearable via `AgentUnpause`).

### 5.5 `AgentNotice` & `RunnerControl` Exact Wire Layouts

```text
AgentNoticeBody =                       // Padded to 16,384 B -> 16,412 B AES-GCM + per-phone kx1 wraps
    u8(1) ‖ u8(sig_suite)
  ‖ account_id (16) ‖ runner_id (16) ‖ agent_id (16) ‖ request_id (16)
  ‖ u8(notice_kind)                     // 0x01 cancel, 0x02 result, 0x03 human_required
  ‖ i64be(issued_at)
  ‖ lp(audit_receipt_body_bytes)        // empty if 0x01/0x03; AuditReceiptBody (Section 7.5, NO inner sig2)
  ‖ lp(extra_payload_bytes)             // <= 4,096 B: empty for 0x01; inbox login JSON for 0x07 result;
                                        // human_required summary UTF-8 for 0x03
// Signed once by runner_sig under context "agent-notice"

RunnerControlBody =                     // Padded to 8,192 B -> 9,821 B kx1 sealed box to runner_kx_pk
    u8(1) ‖ u8(sig_suite)
  ‖ account_id (16) ‖ runner_id (16)
  ‖ approver_id (16) ‖ u64be(approver_epoch)
  ‖ control_id (16)                     // random UUIDv4; runner persists consumed control_ids!
  ‖ u8(control_kind)                    // 0x01 agent_stop, 0x02 lease_refresh, 0x03 agent_unpause
  ‖ u8(signer_key_kind)                 // 0x01 approver_sig, 0x02 lease_sig (ONLY valid for 0x01/0x02!)
  ‖ u8(target_scope)                    // 0x00 all_runner, 0x01 specific_agent, 0x02 specific_request
  ‖ target_id (16)                      // agent_id / request_id / zeros
  ‖ u8(reason_code)                     // 0x00 normal, 0x01 user_stop, 0x02 account_key_rotated, 0x03 runner_revoked
  ‖ i64be(issued_at)                    // MUST be within ±300s AND strictly >= runner.last_control_ts[approver_id]
// Signed by lease_sig ("agent-control-lease") for 0x01/0x02, or approver_sig ("agent-control-admin") for 0x03
```

---

## 6. Klavidor Server HTTP & Push Contract (`/kem/v1/agents/*`)

### 6.1 Feature Flag, Opt-In & Home-Server Isolation

- Feature flag `agent-access-1`, off per account by default.
- **`POST /kem/v1/agents/enable` matches `reauth.rs` verbatim:** Takes inline OPAQUE fresh proof `{loginState, finalization, proof?, approverSetSigned, approverDevicePop}` (or WebAuthn `proof: {"webauthn": ...}` for passwordless SSO accounts) — there is no separate `/kem/v1/reauth` endpoint.
- **Home server only:** Federation replicas return `409 {"error":"home_server_required"}`. Nothing under `/kem/v1/agents/*` replicates.
- **Ephemeral storage & caps:** Pending `AgentRequest` and `AgentRelease` blobs (TTL ≤ 900s) SHOULD be stored in bounded server RAM (or a dedicated `synchronous=NORMAL` ephemeral SQLite DB, isolating vault commits from SQLite single-writer fsync contention) and hard-deleted immediately on fetch/cancel/expiry. Un-acked `AgentResult` notices are capped at **200 items / 4 MiB per runner** (FIFO eviction; runner retains its local audit log).
- Every endpoint includes `X-Klavidor-Server-Now: <unix_ts>` so clients warn users immediately if local clock drift exceeds 30s.

### 6.2 Runner DPoP Authentication & Strict Namespace Isolation

Runners authenticate strictly per `kemlock-api-kem/src/dpop.rs`:
- `Authorization: DPoP <runner_access_token>` + `DPoP: <ES256|EdDSA JWT>` with `htm`, **full `htu` (`scheme://host[:port]/path`, no query)**, `iat` (`±60s`), unique `jti`, `ath = base64url_nopad(SHA-256(ASCII(runner_access_token)))`, and server **`nonce`** (handling `401` + `WWW-Authenticate: DPoP error="use_dpop_nonce"` + `DPoP-Nonce` header).
- Runner access tokens have short TTL (`access_ttl`, default 10 min) and rotate via DPoP-bound `POST /kem/v1/agents/runner/token/refresh` checked live against the non-revoked runner table. The refresh token just replaced answers with the same new pair for 60 seconds, for the same DPoP key only, so a lost reply does not force a new pairing. Used later than that, or with another key, a replaced token revokes the runner.
- **A runner's second key.** A refresh may carry `deviceProof`, the proof by the runner's ML-DSA-87 key over this DPoP proof and the 32 bytes of the refresh token, purpose 2 ([crypto.md](./crypto.md), "Device proofs: DPoP and the second device key"). A claim sends none. The first valid one, at the runner's home, stores the key's hash in one conditional update, and a runner does that at once by renewing right after its claim. From then on a refresh without a proof is `401 device-proof-required`, one whose signature does not verify `401 device-proof-invalid` (neither uses the token up), and one by another key `401 device-proof-mismatch`, which revokes the runner: it has to pair again. The proof is checked before the rules for a replaced token, and the rotation names the hash that was checked. The body of this route is at most 16 KiB.
- **Strict route namespace separation:** `agent-runner` tokens are permitted **ONLY** under `/kem/v1/agents/runner/*` (and `/kem/v1/live` if multiplexed for runner wake signals). Every phone/account endpoint lives under `/kem/v1/agents/*` (outside `/runner/*`) and rejects `agent-runner` tokens (`403`).
- **Authenticated Approver Device Binding:** Server binds each `approver_id` to its `device_id` and DPoP key: via `approver_sig` proof-of-possession at `/enable`, and for an added approver the key of the session that asked to enrol it. Every phone route (`/requests`, `/release`, `/control`, `/approvers`, `/manifest`, `/pair`) MUST verify that the caller's `device_id` and DPoP key are the active approver's (a sign-in can name any device id of the account). A phone whose DPoP key changed signs for the new one with `POST /approvers/rebind` (`{approverDevicePop}`), and until then is answered `403 not-enrolled-approver`.

### 6.3 Complete Route Table

**Phone / Enrolled Approver Routes (standard DPoP session + `caller.device_id` bound to active `approver_id`):**

| Method & Path | Content-Type / Summary |
| --- | --- |
| `POST /kem/v1/agents/enable` | Inline OPAQUE/WebAuthn proof + initial `ApproverSetSigned` + `device_id` PoP → `204`. |
| `POST /kem/v1/agents/disable` | Revokes all runner tokens, purges all slots/requests/inbox → `204`. |
| `POST /kem/v1/agents/approvers/enroll` | Phone 2 uploads signed/MACed candidate `ApproverEntry` (180s TTL) → `201`. An account holds at most 16 unexpired enrolment slots (`409 too-many-slots`). |
| `GET /kem/v1/agents/approvers/enroll/{enrollId}` | Phone 1 fetches candidate entry for QR verification → `200`. |
| `POST /kem/v1/agents/approvers` | Atomic CAS (`epoch == current + 1`) updating account `ApproverSetSigned` + per-runner `ApproverSetBox`es (`application/octet-stream` or multipart) → `204`. Every active runner needs a box: `409` with `missingRunnerIds` names those left out. A runner with 32 boxes unacknowledged takes no more: `409` with its `runnerId`, until it catches up or is revoked. Open pairings are dropped. |
| `POST /kem/v1/agents/pair` | Phone opens QR pairing slot (`pollVerifier`, `PhonePairInit`) → `201`. An account holds at most 16 unexpired pairing slots (`409 too-many-slots`). |
| `GET /kem/v1/agents/pair/{pairingId}` | Phone polls for `RunnerPairCommit` → `200`. |
| `POST /kem/v1/agents/approvers/rebind` | `{approverDevicePop}`: an approver signs for the DPoP key of its current session → `204`. |
| `POST /kem/v1/agents/pair/{pairingId}/activate` | Activates paired runner, stages DPoP tokens → `204`. An account has at most 32 paired runners (`409 too-many-runners`), and what Agent Access stores counts toward its storage limit. |
| `POST /kem/v1/agents/pair/sas/commit` & `/reveal` & `/activate` | Sequential Vaudenay 7-word SAS camera-less pairing endpoints (300s TTL). An account holds at most 16 unexpired SAS slots (`409 too-many-slots`). |
| `DELETE /kem/v1/agents/runners/{runnerId}` | Revokes runner access/refresh tokens immediately & purges inbox/requests → `204`. |
| `GET /kem/v1/agents/requests` | Lists open pending requests for caller's bound `approver_id` (raw binary or JSON manifest + binary fetch) → `200`. |
| `POST /kem/v1/agents/requests/{requestId}/release` | `application/octet-stream` exact **`34,397 B`** `release_box`. Atomic first-writer-wins among active bound approvers (`409` if answered/cancelled/expired) → `204`. |
| `POST /kem/v1/agents/runners/{runnerId}/control` | `application/octet-stream` exact **`9,821 B`** `RunnerControl` (`X-Control-Id: <uuid>`). Wakes runner → `204`. Dropped after 10 minutes if not acknowledged: the runner refuses one older than 300 s. |
| `POST /kem/v1/agents/runners/{runnerId}/manifest` | `application/octet-stream` `CapabilityManifestBox` (`X-Manifest-Seq: <u64>`). Replaces prior queued manifest → `204`. |
| `GET /kem/v1/agents/notices` & `DELETE /kem/v1/agents/notices/{noticeId}` | Fetch & ack sealed `AgentResult` / `HumanRequired` notices → `200` / `204`. |

**Runner Routes (pairing endpoints use `X-Klavidor-Pair-Poll`; all `/runner/*` routes require `agent-runner` DPoP token and enforce `resource.runner_id == caller.runner_id`):**

| Method & Path | Content-Type / Summary |
| --- | --- |
| `POST /kem/v1/agents/pair/{pairingId}/fetch` | `X-Klavidor-Pair-Poll` → fetches `PhonePairInit`. |
| `POST /kem/v1/agents/pair/{pairingId}/commit` | `X-Klavidor-Pair-Poll` + DPoP proof → uploads `RunnerPairCommit`. |
| `POST /kem/v1/agents/pair/{pairingId}/claim` | `X-Klavidor-Pair-Poll` + DPoP proof → claims `{runnerId, accessToken, expiresIn, refreshToken}` once, deletes slot. |
| `POST /kem/v1/agents/pair/sas/start` & `/commit` & `/claim` | Runner half of sequential Vaudenay SAS camera-less pairing. |
| `POST /kem/v1/agents/runner/token/refresh` | DPoP-bound refresh token rotation (checked live against non-revoked runner table) → `200`. The token just replaced is answered for 60 s. |
| `POST /kem/v1/agents/runner/requests` | `application/octet-stream` binary framing (`requestId`, `expiresAt`, exact `16,412 B` `body_ct`, `N × 1,661 B` `key_boxes`). Enforces max 10 open/runner & 60/hr/runner. Triggers fast-path push → `201`. |
| `GET /kem/v1/agents/runner/requests/{requestId}` | Returns `202` (`pending`), `410` (`expired`), or `200 application/octet-stream` exact **`34,397 B`** `release_box` (atomically erased on read; the request's id is kept 7 days, so its result can be checked). |
| `POST /kem/v1/agents/runner/requests/{requestId}/cancel` | Binary `16,412 B` `AgentNotice(cancel)` + `key_boxes`. Deletes pending request; sends silent background wake → `204`. |
| `POST /kem/v1/agents/runner/requests/{requestId}/result` | Binary `16,412 B` `AgentNotice(result|human_required)` + `key_boxes`. Capped at 200/runner and 120/hr/runner (`429`); `requestId` must be the runner's own (`404`) → `204`. |
| `GET /kem/v1/agents/runner/inbox` | Lists pending `controls`, `approverUpdates` (ordered chain, at most 32, oldest first), and latest `manifestSeq`. |
| `DELETE /kem/v1/agents/runner/inbox/controls/{controlId}` | Acks and deletes processed `RunnerControl` → `204`. |
| `DELETE /kem/v1/agents/runner/inbox/approvers/{approverEpoch}` | Acks and deletes processed `ApproverSetBox` → `204`. |
| `GET /kem/v1/agents/runner/manifest` | Fetches latest `CapabilityManifestBox` (`application/octet-stream`) → `200`. |
| `POST /kem/v1/agents/runner/lease-wake` | Rate-limited (1/hr/runner) silent nudge waking user's phone when 7-day lease expires → `202`. |

### 6.4 Real-Time Wakeups (`/kem/v1/live`) & Fast-Path Push (APNs + UnifiedPush, No FCM)

1. **WebSocket `/kem/v1/live` scaling & reverse-proxy compatibility:**
   - Reuse **`/kem/v1/live`** (WebSocket with 30s server Ping frames) for BOTH mobile apps and authenticated `agent-runner` tokens — guaranteeing zero breakage with shipped `deploy/proxy/nginx/kemlock.conf` (`location = /kem/v1/live`) and HAProxy! (If a dedicated path is later added, update `nginx/kemlock.conf` regex simultaneously.)
   - Replace `LiveHub`'s global `broadcast::channel(256)` with **per-`user_id` and per-`runner_id` sharded channels** (O(1) fanout, zero `Lagged` thundering herds) and push-invalidate revoked runners via in-process / `PG_NOTIFY` rather than 60s DB polling.
   - Increase/exempt authenticated runner connections from strict `64/IP` office-NAT caps via per-runner connection limits (max 2 live sockets per `runner_id`).
2. **Dedicated Fast-Path `AgentPushSender` (bypassing 1,000 ms `sync` gather delay):**
   - Micro-batches `agent_alert` sends over a **50–100 ms** window (up to 500 tokens/call → 5,000 alerts/sec within Push Relay's 600 req/min limit) with 1 transient retry on `429`/`5xx`.
   - Uses a **persistent pooled HTTP/2 `reqwest::Client`** with a custom SSRF-validating `reqwest::dns::Resolve` (saving 150–400 ms per push over cold per-call clients).
   - **iOS (APNs direct or Push Relay `"type": "agent_alert"`):** `apns-push-type: alert`, `apns-priority: 10`, `apns-expiration: now + 300`, opaque random `apns-collapse-id`, fixed payload `{"aps":{"alert":{"loc-key":"AGENT_REQUEST_WAITING"},"sound":"default","interruption-level":"time-sensitive"},"kind":"agent_alert"}` — zero account/target metadata, no inline Approve action. `push-relay.md` MUST be updated to document `"type": "agent_alert"`, optional opaque `collapseId`, `expirationSec`, and the privacy/DPA notice that the relay sees alert timestamps.
   - **Android (UnifiedPush — no FCM, empty body per `unifiedpush.rs`):** Posts an **empty body** (RFC 8030 compatible across strict distributors and zero metadata leak to `ntfy.sh`) with headers `Urgency: high` and `TTL: 300`. The Android app wakes immediately, polls `/kem/v1/agents/requests`, and displays the local alert only if open requests exist.
   - **`AgentCancel` uses silent background push** (`apns-push-type: background`, `Urgency: normal`) so cancelling a request dismisses the prompt silently without buzzing the phone a second time.

---

## 7. Vault Storage & Declarative Policy Schema (`policy1`)

### 7.1 Phone-Signed Vault Items (`kem1`) & Anti-Spoofing Manifest

All persistent agent state lives in standard end-to-end encrypted `kem1` vault items ([crypto.md](./crypto.md#kem1-the-item-envelope)). Because browser extensions and the web vault hold the account's `item-wrap` and `sig` keys, **account `writeSignature` alone MUST NOT be trusted for `agent-*` items.**

Every `agent-*` `kem1` item plaintext MUST wrap its JSON payload in a **phone-signed inner envelope**:

```text
AgentVaultEnvelope =
    u8(1) ‖ u8(sig_suite)
  ‖ account_id (16) ‖ item_id (16) ‖ u64be(item_revision)
  ‖ lp16(kind_ascii) ‖ u8(deleted_tombstone_flag)
  ‖ approver_id (16) ‖ u64be(approver_epoch)
  ‖ lp(inner_json_utf8)
// Signed by approver_sig under context "agent-vault-state" -> stored as {envelopeB64u, sigB64u} inside kem1 JSON
```

Enrolled phones ALSO maintain a phone-signed `agent-state-manifest` (carrying monotonic `u64be state_seq`, permanent tombstones of all revoked `runner_id`s and `approver_id`s, and a map of `{item_id -> (min_revision, sha256(inner_json))}`) pinned locally on each enrolled phone. An enrolled phone MUST reject and loudly warn the user if any `agent-*` `kem1` item lacks a valid `"agent-vault-state"` signature from an active enrolled phone, has a rolled-back `state_seq`, or resurrects a tombstoned runner/approver or tampers with `"First time"` counters.

| `kem1` `kind` | Contents | Sync Policy |
| --- | --- | --- |
| `agent-approver-set` | Current `ApproverSetSigned` + permanent revoked phone tombstones | Synced to mobile apps |
| `agent-state-manifest` | Monotonic `state_seq`, revoked runner/approver tombstones, grant & counter digests | Synced to mobile apps |
| `agent-runner` | Paired runner record (`runner_id`, keys, `dpop_jkt`, label, permanent `revoked` tombstone) | Synced to mobile apps |
| `agent-identity` | Named agent (`agent_id`, `slug`, `runner_id`, label, allowed classes, `allowCreateLogin`, signed history counters) | Synced to mobile apps |
| `agent-grant` | Per-item Agent Access policy binding one `item_id` to `agent_id`s (§7.2) | Synced to mobile apps |
| `agent-profile` | Phone-approved CLI profile manifest + `profile_manifest_hash` (§7.3) | Synced to mobile apps |
| `agent-inbox-login` | Newly created login from `browser_create_login`, awaiting human acceptance | Synced to mobile apps |
| `agent-receipt-batch` | Immutable zstd-compressed 10–15 KiB chunk of chained `AuditReceiptBody` records with **1 checkpoint `sig2`** (§7.5) | **Excluded by default for extensions** via `GET /kem/v1/sync?excludeKinds=agent-receipt-batch` (preserving Chrome's 10 MiB `storage.local` quota). Reconciles `item.rs` 1 MiB vs `kem1.dart` 2 MiB ceiling at `1 MiB` max item size. |

### 7.2 Zero-Secret `CapabilityManifest` (Phone → Runner Sync)

Because the runner holds no vault, whenever an enrolled phone updates `agent-identity`, `agent-grant`, or `agent-profile`, it pushes a signed, `kx1`-sealed **`CapabilityManifestBox`** (`POST /kem/v1/agents/runners/{runnerId}/manifest`) containing **zero secrets and zero ungranted vault items**:
- `u64be manifest_seq` (monotonic), `account_id`, `runner_id`, `approver_id`, `approver_epoch`.
- For each enabled `agent_id` on this runner: `slug` (resolving `hello({agent: "release-bot"})`), enabled/paused flag, `allowCreateLogin`, and for each granted `handle`: `{handle, label, kind, class, hosts, approvalMode, presetSummary, allowedMethods, pathTemplates, bodyConstraintSummary, graphqlAllowedOps, profileArgSchema}`.
- Enables local `list_allowed()`, `list_profiles()`, `describe_grant()`, and uniform `150ms ± 20ms` `not_available` checks without waking the user's phone on typos or probes.

### 7.3 `agent-grant` & `NarrowedScope` Schema (`policy1`, Version 1)

```json
{
  "schema": "policy1",
  "version": 1,
  "grantId": "uuid",
  "handle": "github-release",
  "itemId": "uuid",
  "allowedAgentIds": ["uuid"],
  "class": "B",
  "approvalMode": "task",
  "requestTtlSec": 300,
  "maxDurationSec": 3600,
  "idleTimeoutSec": 1200,
  "wipeOnLock": true,
  "presetRef": { "id": "github-releases-v1", "sha256": "..." },
  "budgets": {
    "maxCalls": 50,
    "maxWrites": 10,
    "maxUploadBytes": 5242880,
    "maxDownloadBytes": 52428800,
    "circuitBreakerConsecutiveErrors": 5
  },
  "http": {
    "hosts": ["api.github.com"],
    "followUnauthenticatedRedirects": ["objects.githubusercontent.com"],
    "pinnedLocal": null,
    "authInjection": { "kind": "bearer", "header": "authorization", "prefix": "Bearer " },
    "restRules": [
      {
        "methods": ["GET"],
        "pathTemplate": "/repos/acme/app/**",
        "maxBodyBytes": 0
      },
      {
        "methods": ["POST"],
        "pathTemplate": "/repos/acme/app/releases",
        "maxBodyBytes": 65536,
        "requireWysiwys": true,
        "summaryFields": ["tag_name", "target_commitish", "draft", "prerelease"],
        "bodyConstraints": {
          "encoding": "json",
          "rules": [
            { "pointer": "/target_commitish", "op": "eq", "value": "main" },
            { "pointer": "/draft", "op": "in", "value": [true, false] }
          ]
        }
      }
    ],
    "blockedPaths": [
      "/user/keys/**",
      "/user/gpg_keys/**",
      "/settings/**",
      "/authorizations/**"
    ],
    "graphql": {
      "endpointPath": "/graphql",
      "mode": "allowlist",
      "allowQueries": true,
      "allowedMutations": ["addComment", "createIssue"],
      "maxDepth": 8,
      "maxAliases": 10,
      "maxExpandedNodes": 1024,
      "blockIntrospection": true
    }
  },
  "browser": null
}
```

#### Hardened Policy Evaluation Rules (Identical on Runner & Phone)

1. **Deny by default & `blockedPaths` precedence:** `blockedPaths` is checked before `restRules`. **Glob semantics:** `prefix/**` MUST match exact `prefix`, `prefix/`, AND `prefix/...` (so `/user/keys/**` blocks `POST /user/keys`, `/user/keys/`, and `/user/keys/123`).
2. **Segment-level path normalization & method-override stripping:**
   - Reject raw `\`, `//`, `;` (matrix parameters), control chars `%00`–`%1f`/`%7f`, double-encoding `%25`, and **case-insensitive** `%2e`, `%2f`, `%5c`.
   - Split on `/` and reject any segment equal to `.` or `..` (while permitting legitimate dots inside filenames/versions like `/releases/v2.1.0`!).
   - Unconditionally strip/reject `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL`, and `X-Rewrite-URL`.
3. **`bodyConstraints` (JSON AND `application/x-www-form-urlencoded`):**
   - When a matched `restRule` defines `bodyConstraints` or `summaryFields`, the runner MUST **require** the declared media type (fail closed on mismatch!) and **forbid outbound `Content-Encoding`**.
   - **`encoding: "json"`:** Accepts normalized `application/json` (or explicit allowlisted `+json`) with optional `charset=utf-8` only. Rejects UTF-8 BOM, trailing bytes, lone surrogates, and duplicate keys **after full `\uXXXX` string unescaping** recursively at every object level! Supports RFC 6901 JSON Pointer plus array wildcard `/*` (e.g. `/items/*/amount`). Numeric comparisons (`eq`, `neq`, `lte`, `gte`) use exact `i128` / arbitrary-precision decimal (no `f64` rounding drift). Regex uses linear-time Thompson NFA. Runner **re-serializes** the validated JSON canonically before sending upstream.
   - **`encoding: "form_urlencoded"` (Stripe, OAuth, etc.):** Accepts normalized `application/x-www-form-urlencoded` (optional `charset=utf-8`), parses flat and bracketed keys (rejecting duplicate keys), enforces constraints (`eq`, `lte`, `gte`, `in`, `regex`, `absent`), extracts WYSIWYS `summaryFields`, and **re-serializes** canonically upstream.
4. **Hardened GraphQL AST Filter:**
   - On `graphql.endpointPath`, enforce: **`POST` only**, **empty query string**, normalized `Content-Type: application/json` (optional `charset=utf-8`), **no outbound `Content-Encoding`**.
   - Top-level body MUST be a JSON object (reject batch arrays `[...]`, `application/graphql`, and `multipart/form-data`) containing **ONLY** keys from `{"query", "operationName", "variables"}` — rejecting `extensions` (blocks Automatic Persisted Queries / APQ!).
   - Reject multi-operation documents unless every operation in the document passes the filter.
   - Detect and reject fragment cycles; enforce hard `maxExpandedNodes` (default `1024`), `maxDepth`, and `maxAliases`.
   - Resolve named and typed/untyped inline fragments (`... { deleteRepo }`) and match every underlying root field name (never the alias!).
   - **Charge every root mutation selection individually against `budgets.maxWrites`** (preventing 10× alias write amplification), block `__*` introspection fields when `blockIntrospection: true`, and re-serialize validated JSON canonically upstream.
5. **Opt-In `pinnedLocal` (Homelab / Self-Hosted Mode, matching `unifiedpush.rs`):**
   ```json
   "pinnedLocal": {
     "host": "homeassistant.lan",
     "port": 8123,
     "allowedCidrs": ["192.168.10.50/32"],
     "tlsPins": ["spki-sha256:<b64u>"],
     "requireHomeZone": false
   }
   ```
   - Default (`pinnedLocal: null`) refuses every IP matching `forbidden_ip`.
   - When `pinnedLocal` is set, resolved IPs MUST fall inside `allowedCidrs` AND MUST STILL NEVER match: `0.0.0.0/8`, `::/128`, loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), multicast, cloud metadata (`169.254.169.254`, **`fd00:ec2::/32`**), or IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), or SIIT addresses; IPv6 zone IDs (`%eth0`) are rejected.
   - Pins MUST carry explicit tags (`spki-sha256:` default — survives 90-day Let's Encrypt renewals — or `cert-sha256:`), with TLS SAN + validity-window verification. CLI helper `klavidor-agent pin-local https://host:port` inspects the endpoint, displays IP + cert chain, defaults to CA/SPKI pinning, and sets `requireHomeZone: false` when a Tailscale/WireGuard CGNAT CIDR is detected.
6. **`authInjection` modes & strict token hygiene:**
   - `bearer`, `basic`, `header`, `aws_sigv4`, `oauth2_refresh`, `github_app`.
   - `oauth2_refresh`: applies full SSRF/resolve-once/HTTPS-only/no-redirect rules to `tokenUrl`; registers minted `access_token` dynamically in the worker scrubber.
   - `github_app`: **fails closed** if `allowedRepos` or `permissions` is empty; registers minted `ghs_*` token in scrubber; calls `DELETE /installation/token` on session teardown.
   - `aws_sigv4`: strips all agent-supplied `x-amz-*` auth/security/copy headers (`x-amz-content-sha256`, `x-amz-date`, `x-amz-security-token`, `x-amz-copy-source`) and SigV4 query parameters, and signs the SHA-256 of the actual canonical request body.
7. **`browser` policy block & handover predicates:**
   ```json
   "browser": {
     "signInHosts": ["github.com"],
     "postLoginHosts": ["github.com", "uploads.github.com"],
     "postLoginUrlPatterns": ["^https://github\\.com/(?!login|session|sessions).*"],
     "allowRawCdp": false,
     "allowDownloads": false,
     "allowClipboard": false,
     "blockCrossOriginForms": true,
     "maxActions": 200
   }
   ```
8. **`NarrowedScope` JSON schema (embedded in `AgentRelease`):** Carries exact effective `{hosts, followUnauthenticatedRedirects, pinnedLocal, authInjectionMeta, restRules, blockedPaths, graphql, budgets, idleTimeoutSec, browser}`. Mid-prompt narrowing on the phone exposes **3 thumb-friendly chips** (Duration: `This task` / `10 min` / `1 call`, Mode: `Read + Write` / `Read-only`, Host/CDP toggles), and labels downgrading `http_open` clearly as *"1 call (payload not previewed)"*.
9. **Coding defaults:** Coding presets default `idleTimeoutSec` to `1200–1800s` (with `wipeOnLock: true` and `maxDurationSec: 3600`), grants may configure `requestTtlSec` up to `900s` (15 min), and the phone displays a **"Recently expired (last 30m)"** history strip.

### 7.4 `agent-profile` Schema & CLI Authoring UX

```json
{
  "schema": "policy1-profile",
  "version": 1,
  "profileId": "npm-publish",
  "runnerId": "uuid",
  "class": "B",
  "approvalMode": "once",
  "snapshotWorkspace": true,
  "executable": { "path": "/usr/bin/npm", "sha256": "...", "requireRootOwned": true },
  "workingDir": { "allowedRoots": ["/var/home/arsslen/src"], "forbidAgentWritable": false },
  "fixedArgsPrefix": ["publish", "--ignore-scripts"],
  "argSchema": [
    { "name": "tag", "flag": "--tag", "type": "enum", "values": ["latest", "next", "beta"] },
    { "name": "dryRun", "flag": "--dry-run", "type": "bool" }
  ],
  "envTemplate": {
    "NPM_CONFIG_REGISTRY": "https://registry.npmjs.org/",
    "NPM_CONFIG_USERCONFIG": "/dev/null",
    "NODE_AUTH_TOKEN": "{{standin:npm_token}}"
  },
  "secretSlots": [{ "slot": "npm_token", "grantHandle": "npmjs-publish", "class": "B" }],
  "timeoutSec": 180,
  "maxOutputBytes": 2097152
}
```

- Supported `argSchema` types: `enum`, `bool`, `int` (`min`/`max`), `regex` (linear-time Thompson NFA), and `relpath_in_cwd` (validated via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`).
- Strictly read-only Class B profiles MAY set `approvalMode: "task"` (bounded by call cap + `argSchema`); mutating profiles and all Class C profiles MUST stay `approvalMode: "once"`.
- **Authoring UX:** `klavidor-agent profile init <preset>` scaffolds from curated templates; `klavidor-agent profile edit <id>` opens `$EDITOR` on a temporary copy, computes a semantic diff, and sends `0x0B profile_pin` displaying only the runner-verified diff on the phone for biometric approval.

### 7.5 Hash-Chained `AuditReceipt` & Checkpoint-Signed Batches

```text
AuditReceiptBody =                      // ~254 B binary, NO per-receipt sig2 (20x smaller!)
    u8(1) ‖ u8(sig_suite) ‖ u8(signer_role) // 0x01 runner, 0x02 phone
  ‖ receipt_id (16) ‖ prev_receipt_hash (32)
  ‖ account_id (16) ‖ runner_id (16) ‖ agent_id (16) ‖ request_id (16) ‖ approver_id (16)
  ‖ u8(action_kind) ‖ u8(security_class) ‖ u8(outcome_code)
  ‖ u32be(calls_made) ‖ u32be(writes_made) ‖ u64be(bytes_uploaded) ‖ u64be(bytes_downloaded)
  ‖ started_at (i64be) ‖ ended_at (i64be)
  ‖ lp16(verified_target_utf8) ‖ lp16(self_reported_run_id) ‖ action_digest (32)

receipt_hash = SHA-256("klavidor/v1/agent-receipt-chain" ‖ AuditReceiptBody)
```

- Inside `AgentResult`, `AuditReceiptBody` is authenticated by `AgentNotice`'s single outer `runner_sig` (no duplicate 4,691 B signature).
- In the vault, the phone flushes immutable **10–15 KiB zstd-compressed `agent-receipt-batch` chunks** (~40–60 chained receipts per chunk) signed once at the batch head by `approver_sig` (`"agent-receipt-batch"`), cutting annual storage from ~124 MiB/yr to **~1.2 MiB/yr** with zero rewrite amplification. Exportable as JSONL / OCSF (`3002` Authentication, `6003` API Activity).

---

## 8. Local IPC Protocol (`ipc1`) & SDK Contracts

### 8.1 Transport, Hardened Socket Permissions & Peer Identity

- **Transport:** Local `AF_UNIX` `SOCK_STREAM` only (no TCP in v1). SDKs and `klavidor-agent mcp` honor **`KLAVIDOR_AGENT_SOCK`** (allowing local mock daemons or containers).
- **Socket paths (Linux / Amethystora):**
  - **Sandboxed agents:** Directory `/run/klavidor-agent/sandboxes/` is **`0700` owned by root/sandbox-launcher** (never traversable by regular user processes!). Only the privileged Amethystora sandbox launcher bind-mounts `/run/klavidor-agent/sandboxes/<agent_id>.sock` into that exact agent's bubblewrap sandbox (and unmounts it inside `runProfile` children). Runner derives `agent_id` from the bound socket path and sets `sandbox_verified = true`.
  - **Unsandboxed local user:** `/run/klavidor-agent/users/<uid>/agent.sock` with mode `0660` and POSIX ACL `group::---,user:<uid>:rw-` (`_klavidor-agent` owned). Runner checks `SO_PEERCRED.uid == <uid>`, captures `SO_PEERPIDFD`, reads world-readable `/proc/<pid>/comm` and `/proc/<pid>/cgroup`, and verifies liveness before and after via `pidfd_send_signal(pidfd, 0)` (no `EACCES` on `/proc/<pid>/exe`, immune to PID reuse). `sandbox_verified = false` is prominently badged on the phone.
- **Connection caps & ownership:** Max 32 concurrent IPC connections and 8 MiB aggregate control-frame buffer per agent; every session handle dies immediately on socket EOF.

### 8.2 Streaming Binary `ipc1` Framing (Solves SSE, 50 MiB Transfers & RAM Bloat)

```text
Frame = u8(frame_type) ‖ u32be(payload_len) ‖ payload_bytes
```

- `frame_type = 0x01` (**JSON control frame**, max `4 MiB`):
  - Request: `{"v":1,"id":"req-1","method":"...","params":{...}}`
  - Event: `{"v":1,"event":"status"|"progress"|"stdout"|"stderr"|"http_response_head"|"http_response_end","ref":"req-1","data":{...}}`
  - Reply: `{"v":1,"id":"req-1","ok":true,"result":{...}}` or `{"v":1,"id":"req-1","ok":false,"error":{"code":"...","message":"...","retryable":false,"retryAfterSec":null}}`
- `frame_type = 0x02` (**Raw binary stream chunk**, 64 KiB max chunk):
  ```text
  u32be(stream_id) ‖ u8(flags: bit0 = FIN) ‖ raw_bytes
  ```
  Eliminates base64url encoding on HTTP request/response bodies and profile stdout/stderr, drops per-request worker RAM from ~132 MiB to **~256 KiB**, unlocks true `ReadableStream` / `AsyncByteStream` SSE streaming (OpenAI/Anthropic), and supports the full `50 MiB` upload/download budgets seamlessly.

### 8.3 Complete `ipc1` Method Catalog & Local Queuing

- **Bounded per-agent local queue:** `klavidor-agentd` still allows at most **1 active phone prompt per `agent_id`** (anti-fatigue), **and** holds up to **4 concurrent local calls** in a FIFO queue (`status: "queued"`), starting each call's server TTL only when submitted. Concurrent calls targeting the same `(grant, task)` coalesce onto the pending handle (zero duplicate prompts!). Sub-requests with `parent_request_present` (`totp_code`, `passkey_assert`) bypass the parent lock cleanly.

| Method | Key Params | Result / Events |
| --- | --- | --- |
| `hello` | `{agent?, clientName, clientVersion, runId?, parentRunId?}` | `{protocol:"ipc1", runnerVersion, agentId, sandboxVerified}` |
| `list_allowed` / `list_profiles` / `describe_grant` | `{handle?}` | Machine-readable granted handles, hosts, allowed methods, path templates, `bodyConstraints`, GraphQL mode/mutations, and profile `argSchema` (strictly for grants assigned to this `agent_id`). |
| `http_open` | `{grant, reason, durationSec?, wait?}` | Streams `status` (`queued`, `pending_approval`, `approved`, `narrowed`). Returns `{handleId, requestId, expiresAt, effectiveScope}` (including narrowed rules/budgets/read-only flag!). |
| `http_request` | `{handleId, method, url, headers, bodyStreamId?, approvalTimeoutMs?}` | Supports **inline WYSIWYS step-up** (pauses call, emits `status: {state:"pending_approval", wysiwys:true}`, runs `0x02` sub-flow, resumes on Approve). Streams `http_response_head` → `0x02` chunks → `http_response_end` (with `budgetRemaining`). |
| `http_once` | `{grant, method, url, headers, bodyStreamId?, idempotencyKey?, reason, wait?}` | WYSIWYS one-shot with optional idempotency key; streams response and wipes secret immediately. |
| `profile_run` | `{profile, args, cwd?, reason, wait?}` | Streams `status` + `0x02` scrubbed `stdout`/`stderr` chunks. Returns `{exitCode, timedOut, durationMs}`. |
| `browser_sign_in` | `{grant, reason, rawCdp?, wait?}` | Streams `status` (`pending_approval`, `human_required`, `ready`). Returns `{handleId, currentUrl, mode:"actions"\|"cdp", cdpWsPath?}`. |
| `browser_action` | `{handleId, action:"goto"\|"snapshot"\|"click"\|"type"\|"select"\|"press"\|"waitFor", ...}` | `goto` enforces `https://` + `postLoginHosts`. Returns `{url, title, snapshot?, untrustedContent:true}`. |
| `browser_create_login` | `{siteUrl, usernameHint?, reason}` | Requires `allowCreateLogin` on `agent-identity` (explicit domain allowlist). Deposits login to Pending Inbox; returns `{inboxItemId, siteHost, handleId?}`. |
| `ssh_exec` / `ssh_pty` | `{grant, host, port?, username, command?, reason}` | **Runner terminates SSH TCP + KEX + pinned host-key verification + `userauth` itself** (never exposes `SSH_AUTH_SOCK`!); streams stdout/stderr/PTY over `0x02` chunks. |
| `git_sign` | `{grant, objectType:"commit"\|"tag", payloadUtf8, reason}` | Class A `SSHSIG` (`"git"` namespace only); returns `{armoredSignature}`. |
| `mtls_open` / `mtls_request` | `{grant, host, port?, reason}` | Class A mTLS TLS 1.3 handshake (`mtls_open` reuses the single verified TLS connection across requests on that connection). |
| `request_status` | `{requestId, waitMs?}` | Long-polls (default `waitMs = 20000`) and returns current state + handle once ready. |
| `handle_close` / `cancel` / `stop` | `{handleId? \| refId?}` | Immediately kills worker cgroup & wipes secrets (`cancel` sends `AgentCancel` only on explicit abort/disconnect). |

### 8.4 Fixed Error Vocabulary & Human Diagnostics

| Code | Meaning |
| --- | --- |
| `denied` | Human tapped Deny on the phone. |
| `not_available` | Unknown grant, item not enabled for this agent, or disabled agent on initial lookup (**uniform `150ms ± 20ms` pacing**). Host mismatch on an already-open handle returns **`policy_blocked`** (never `not_available`). |
| `busy` | Per-agent local queue full (`retryAfterSec` set, `retryable: true`). |
| `paused` | Agent paused (`retryAfterSec` set; clearable via phone `AgentUnpause`). |
| `lease_expired` | 7-day phone check-in expired — open Klavidor on your phone to refresh (distinct from `runner_offline`, triggers `lease-wake`). |
| `runner_offline` | Runner cannot reach Klavidor Server. |
| `timed_out` | Request expired without human answer. |
| `cancelled` | Caller aborted via `AbortSignal` / `cancel`. |
| `policy_blocked` | Violated REST path, `bodyConstraints`, GraphQL AST rule, open-handle host list, arg schema, or `forbidden_ip`. |
| `budget_exceeded` | Call, write, or byte cap reached, or circuit breaker tripped. |
| `human_takeover_unavailable` | CAPTCHA/2FA requires human takeover on a headless/SSH host with no display session. |
| `failed` | Sanitized upstream or internal failure (never echoes secrets). |

**Human-only local diagnostics & Phase 3 mock mode:**
- `klavidor-agent doctor` / `klavidor-agent debug-last` (Polkit/admin-only, unavailable to sandboxes) prints exact non-secret causes (`grant_typo`, `host_mismatch`, `body_constraint_failed:/amount`, `graphql_mutation_blocked`, clock drift warnings).
- `klavidor-agent dev-mock --policy ./dev.json --auto-approve` ships in **Phase 3** with fake fixture credentials (never touches any vault, prints loud `[MOCK]` banners) so developers iterate locally without unlocking their phone 40×/day.

### 8.5 Language SDK & MCP Contracts

- **TypeScript (`@klavidor/agent`, Apache-2.0):** Pure JS/TS over Unix socket; `broker.fetch` returns a real streaming `Response` (`ReadableStream`) conforming to Web `typeof fetch`; exports **`broker.placeholderKey`** (`"klavidor_broker_injected_do_not_use"`) for `new Stripe()` / `new OpenAI()` / `new LinearClient()` constructors; throws typed non-retryable **`KlavidorBrokerError`** (also delivered to `onStatus` so third-party SDK catch wrappers cannot swallow `policy_blocked`/`budget_exceeded`); `[Symbol.asyncDispose]()` calls `handle_close`; supports `AbortSignal`.
- **Python (`klavidor-agent`, Apache-2.0):** `broker.httpx_transport()` (`AsyncByteStream` streaming, separating `approval_timeout` from `httpx`'s 5s default `read_timeout`!) and `broker.requests_adapter()`; exports `broker.placeholder_key`; `async with` / `with` deterministic cleanup.
- **Rust (`klavidor-agent-client`, Apache-2.0):** Zero vault/crypto deps; streaming `http::Request`/`Response` + `tower::Service`; RAII `Drop`.
- **MCP Server (`klavidor-agent mcp`, AGPL-3.0-only):**
  - Accepts `--agent <slug>` / `KLAVIDOR_AGENT` and `KLAVIDOR_AGENT_SOCK`.
  - **Auto-caches open task handles per `grant`** for the stdio process lifetime (eliminating manual `handle_id` juggling by LLMs; releases on EOF/`stop`).
  - **Double-execution-safe timeout handling:** Defaults `--mcp-wait-timeout-sec=25` (max 45s even when `_meta.progressToken` is present, emitting 5s `notifications/progress` ticks `"Waiting for approval on enrolled phone (20s)..."`). On wait-window expiry, hands off `{status: "pending", request_id, poll_wait_ms: 20000}` **WITHOUT sending `AgentCancel`**, and `request_status` long-polls for `20s` by default (preventing tight LLM polling loops and 60s double-execution races on `http_once`).

---

## 9. Runner Execution Engine & Sandbox Invariants

### 9.1 Privilege Separation, Locked Slab & Atomic `cgroup.kill`

1. **System user & hardened unit:** `klavidor-agentd` runs as `_klavidor-agent` (`ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `MemoryDenyWriteExecute=yes`, `LimitMEMLOCK=16M`).
2. **Page-aligned `mmap` secret slab:** Allocates one 512 KiB page-aligned `mmap` region at startup, calls `mlock()` + `madvise(MADV_DONTDUMP)` **once** (never calling `munlock()` mid-process on unaligned heap allocations, avoiding sibling-secret unlocking), and sub-allocates zeroized secret slots inside it.
3. **Internal process split & atomic cgroup teardown:**
   - **Core Daemon:** outbound internet restricted strictly to Klavidor Server; passes a single scoped secret + `NarrowedScope` to a worker over an anonymous `socketpair` (never CLI args/env).
   - **Workers:** each runs in a dedicated **cgroup v2 sub-cgroup + PID namespace** (`MemoryMax=1G`, `PidsMax=128`). On close, Stop, budget exhaustion, or leak detection, the Core Daemon writes `1` to **`cgroup.kill`** (atomically killing the worker AND all Chromium/bubblewrap grandchildren) and unmounts/unlinks all `tmpfs` directories and sockets itself.
   - **HTTP zygote:** Maintains 1 idle credential-free HTTP worker with pre-parsed root CAs (inherited read-only `memfd`) so `http_once` executes in <2 ms spawn latency.
4. **Live Desktop Indicator & Local Stop:** Publishes non-secret session metadata (`agentName`, `targetHost`, `class`, `expiresAt`) to Amethystora's live pill IPC (`apps/agent-tools/src/history.rs`) with one-click server-free Stop (`klavidor-agent stop`).

### 9.2 HTTP Broker Worker Invariants

1. **Resolve-once DNS + HTTP/2 connection pooling:** Resolves `host` once, validates **every** returned IP against `forbidden_ip` (or `pinnedLocal`), opens TLS directly to the validated IP with SNI = `host`, and reuses that pinned HTTP/2 connection inside the session worker (re-validating only on reconnect / DNS TTL ≤ 60s — cutting per-call latency to 5–15 ms while staying immune to DNS rebinding).
2. **Redirects:** `redirect::Policy::none()` by default (unconditionally forbidden on `http_once`). If `followUnauthenticatedRedirects` includes the redirect target host (e.g. `objects.githubusercontent.com`), follows with **all auth headers stripped** after full `forbidden_ip` + HTTPS validation.
3. **Compression & Aho-Corasick streaming scrubber:** Sends `Accept-Encoding: gzip, br`, decompresses incrementally while charging **both compressed and decompressed bytes** against `budgets.maxDownloadBytes` (rejecting nested/unknown encodings and decompression bombs). Scans via one compiled **Aho-Corasick DFA** per worker with overlap **`max_secret_len * 3 + 16`**, matching raw, all 3 base64 + 3 base64url alignment cores, upper/lower hex, URL-encoded, and JSON-escaped variants of all active vault AND dynamically minted session tokens.

### 9.3 MITM Stand-In Proxy Worker Invariants (`runProfile`)

1. **Strict HTTP/1.1 & HTTP/2 reconstruction:** Enforces exact authority equality across `CONNECT host == TLS SNI == HTTP/2 :authority == Host == approved host`. Rejects non-approved hosts, upgrades (`WebSocket`/`h2c`), `TRACE`, absolute-form targets (`https://...`), request trailers (H1/H2), framing conflicts, and CRLF in HTTP/2 headers.
2. **Stand-in leak trap:** Generates fresh `klv_standin_<32_hex>` per run. Scans URL, query, body, and **all** headers BEFORE substitution; substitutes **only** on exact full-header match in `authInjection.header`. Any appearance elsewhere immediately returns `403`, kills the cgroup (`outcome = leak_blocked`), wipes the secret, and alerts the phone. Whenever response scrubbing/decompression modifies body length, strips `Content-Length`/`Content-Encoding` and emits clean chunked framing.
3. **Name-Constrained Session CA & Fedora/Linux CA mounts:** Ephemeral ECDSA P-256 CA (`BasicConstraints: CA=TRUE, pathlen=0`, RFC 5280 `NameConstraints` with `dNSName` for approved hosts and `iPAddress` for `pinnedLocal` IP literals). Inside the bubblewrap sandbox mount namespace (`--unshare-net`), bind-mounts the session CA over **all present system paths** (`/etc/pki/tls/certs/ca-bundle.crt`, `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, `/etc/ssl/certs/ca-certificates.crt`) AND sets `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`.

### 9.4 `runProfile` & Class C Isolation Invariants

1. **Zero-TOCTOU execution:** Opens `workingDir` via `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH)` + `fstat` + `fchdir(dirfd)`; opens executable via `O_RDONLY | O_NOFOLLOW` + ownership/`sha256` check + `fexecve(exe_fd)` (never `/bin/sh -c`).
2. **Environment & workspace config hardening:** Always calls `env_clear()`, binds empty ephemeral `HOME` and `TMPDIR`, sets `stdin: /dev/null`, `CI=1`, `PYTHONSAFEPATH=1`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `NPM_CONFIG_USERCONFIG=/dev/null`, blocks/masks workspace `.npmrc` and `.git/config` hooks, unmounts `/run/klavidor-agent/sandboxes`, scrubs streamed `stdout`/`stderr`, and snapshots/tree-hashes `workingDir` into `action_digest` when `snapshotWorkspace: true`.
3. **Class C distinct UID via transient systemd unit:** Because `klavidor-agentd` runs under `NoNewPrivileges=yes`, Class C profiles spawn via a minimal privileged systemd template unit (`klavidor-classc@.service` with `DynamicUser=yes`, `--unshare-pid --unshare-net`, private `/tmp` and `/dev/shm`), verifying target binary + parents are root-owned, `workingDir` is non-agent-writable, and passing file secrets strictly via sealed `memfd` (`/proc/self/fd/N`).

### 9.5 Clean-Room Browser Worker Invariants

1. **Separate Browser UID & Concurrency Cap:** Runs under a **distinct unprivileged browser UID** (NOT `_klavidor-agent` — zero access to `/var/lib/klavidor-agent/` keys/profiles!), inside `--unshare-net --unshare-pid`, empty mount namespace, capped at **2–3 concurrent browser sessions per runner**, with bounded `tmpfs` (`size=128M,nr_inodes=16k`) and cgroup (`MemoryMax=1G, PidsMax=128`). May pre-spawn a blank credential-free Chromium instance in parallel while waiting on phone approval (hiding 1–2.5 s of cold start).
2. **Chromium flags:** `--disk-cache-size=1`, `--disable-features=BackForwardCache`, `--site-per-process`, `--disable-extensions`, `--no-first-run`, `--disable-sync`, `--proxy-server=...`, **`--proxy-bypass-list="<-loopback>"`**, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--disable-quic`, and Chromium managed policy disabling built-in password manager and autofill.
3. **Sign-in, Human Takeover & Handover Barrier:**
   - Navigates strictly to stored `login_url` (`signInHosts`, HTTPS exact match).
   - If CAPTCHA/2FA appears, checks for a local Wayland display (failing fast with `human_takeover_unavailable` on headless/SSH hosts), emits `AgentNotice(human_required)` to phone + desktop pill, and displays the isolated Wayland takeover window with a **runner-owned top chrome bar** (`[ Done — Hand Over to Agent ]` / `[ Cancel ]`).
   - Handover triggers only when the user taps `[ Done — Hand Over ]` OR URL satisfies `postLoginUrlPatterns` (preventing premature handover when `signInHosts` overlaps `postLoginHosts`, e.g. `github.com`).
   - **Hard cleanup at handover:** Unregisters ALL Service Workers, purges all cookies, `localStorage`, `IndexedDB`, and `CacheStorage` for every origin **not** in `postLoginHosts` (preventing IdP SSO cookie theft from `accounts.google.com` / `acme.okta.com`!), clears History/autofill DBs, closes all login tabs, waits up to **1.5 s** for login renderer PID exit (then `SIGKILL`s login renderer PID), zeroizes password memory, and opens a fresh tab on the destination URL.
4. **Semantic Actions & Filtered Raw CDP:**
   - `browser_action(goto)` enforces `https://` + `postLoginHosts` (blocks `javascript:`, `file://`, `data:`).
   - `snapshot` bounds output (default ≤1,500 nodes / viewport-scoped), strips `<input type="password">`, `autocomplete="cc-*"` / `one-time-code`, hidden values, cookies, and scripts, wraps text in `{untrustedContent: true}`, and blocks `<form action>` targets outside `postLoginHosts`.
   - `rawCdp` proxy filters out `DOM.setFileInputFiles`, `Browser.*`, and cookie/storage queries for non-`postLoginHosts` origins.
5. **Passkey Relay (Class A):** Intercepted strictly at Chromium's browser-process / FIDO boundary (never CDP virtual authenticator, never page-world JS). Phone verifies `origin` by **exact host match** against `grant.browser.signInHosts` (no WebAuthn `rpId` suffix matching) and rejects `crossOrigin` / iframe requests.

---

## 10. State Machines & Security Analysis

### 10.1 Pairing State Machine

```text
[IDLE] --(admin/Polkit pair)--> [QR_SHOWN (180s scan TTL)]
  --(phone scans & POSTs /pair; +120s TTL, max 300s)--> [SLOT_OPEN]
  --(runner /fetch + /commit with X-Klavidor-Pair-Poll + DPoP)--> [COMMITTED]
  --(human confirms 10-digit code & optional Replace Runner; biometric)--> [ACTIVATED]
  --(runner /claim once, pulls CapabilityManifestBox, wipes pairing_secret)--> [PAIRED]

Timeout, MAC/hash mismatch, or cancel --> [ABORTED] (slot deleted, secrets wiped)
```

### 10.2 Request & Approval Lifecycle State Machine

```text
[IPC_CALL] --(another prompt open on agent_id)--> [QUEUED (depth<=4; coalesces same grant+task)]
[QUEUED / IPC_CALL] --(runner posts 16412B body_ct + key_boxes)--> [PENDING (300..900s TTL)]
  |--(explicit cancel / socket EOF)--> [CANCELLED] (AgentCancel -> silent phone wake; wipe kx1_sk)
  |--(now > expires_at + 15s grace)--> [EXPIRED] (wipe kx1_sk; server deletes blobs)
  |--(phone signs Deny / Deny+Pause, posts 34397B release_box)--> [DENIED]
  `--(phone signs Approve <= expires_at-10s, posts 34397B release_box)--> [RELEASED]
        --(runner fetches once, server deletes box, verifies + wipes kx1_sk)--> [ACTIVE_SESSION]
```

### 10.3 Active Session State Machine

```text
[ACTIVE_SESSION]
  |--(inline WYSIWYS step-up / CAPTCHA takeover)--> [PAUSED_WAITING_HUMAN] --> [ACTIVE_SESSION]
  |--(handle_close / socket EOF)--> [CLOSED: done]
  |--(local Stop CLI/pill)--> [CLOSED: stopped_local]
  |--(phone RunnerControl AgentStop)--> [CLOSED: stopped_remote]
  |--(budget cap or 401/403 circuit breaker)--> [CLOSED: budget_exceeded | circuit_breaker]
  |--(stand-in outside configured header)--> [CLOSED: leak_blocked]
  |--(idle_timeout / expires_at / screen lock)--> [CLOSED: expired]

Every exit MUST: write cgroup.kill=1 -> unlink tmpfs/sockets -> zeroize slab slot -> append AuditReceipt -> upload AgentResult.
```

### 10.4 Security Properties & Honest Residual Limits

| Property | Enforced By |
| --- | --- |
| **Confidentiality vs. Agent** | Separate `_klavidor-agent` & browser UIDs, `mmap` locked slab, zero secret types in `ipc1`/SDKs, handover cookie/SW purge, semantic snapshots. |
| **Confidentiality vs. Server** | `kx1` + `AES-256-GCM` E2EE, requests sealed only to enrolled phones, raw constant-size envelopes (`16,412 B` / `34,397 B` / `9,821 B`), zero post-fetch retention, empty-body UnifiedPush. |
| **Authenticity & Anti-Hijack** | Biometric `approver_sig` on phones only; split non-biometric `lease_sig` restricted to lease/stop; inner `"agent-vault-state"` signatures on all `agent-*` `kem1` items; hash-chained `ApproverSet` + server CAS + device PoP; QR & 7-word Vaudenay SAS pairing; DPoP with `DPoP-Nonce` + strict `/runner/*` scope isolation. |
| **WYSIWYS Integrity** | `action_digest` binds exact canonical HTTP/form/JSON/args/workspace/Class-A inputs into phone's signed release; runner verifies before injecting credential. |
| **Forward Secrecy & Anti-Replay** | Per-request ephemeral `one_time_kx1` key destroyed on unseal/cancel/grace-expiry; persisted `request_id` and `control_id` sets; monotonic `issued_at`, `approver_epoch`, `state_seq`, and permanent tombstones. |
| **Honest Residual Limits** | (1) Root/admin on the host can read runner memory; (2) a malicious server can delay a remote phone-initiated Stop until expiry (≤1h; local Stop still works immediately); (3) unsandboxed same-UID processes can ask under each other's agent slug (badged unverified on phone); (4) an agent can misuse whatever actions the human approves within allowed scope and budgets; (5) Push Relay (if opted in for iPhones without an operator APNs key) observes `agent_alert` timestamps. |

---

## 11. Test Vectors & Conformance Suite

All test vectors live in `test-vectors/agent1/` (Apache-2.0 / CC0) and MUST pass identically across Rust (`kemlock-crypto`, `klavidor-agentd`, `klavidor-agent-client`) and Dart/FFI (`kemlock-core`, Klavidor mobile app).

### 11.1 Required Deterministic Vector Files

| File | What It Pins |
| --- | --- |
| `padding.json` | Valid `8,192 B`, `16,384 B`, and `32,768 B` padded buffers (`4,704 B` `sig2` inner framing); rejection of wrong length, `len == 0`, overflow, and single non-zero trailing byte. |
| `pairing.json` | `pairing_secret` → `pairing_id`, `k_pair_*`, `poll_verifier`, `runner_pk_hash`, QR URI, `lp`-framed `PhonePairInit` / `RunnerPairCommit`, and exact 10-digit check code. |
| `sas_pairing.json` | Sequential Vaudenay SAS (`C_phone`, `r_phone`, `r_runner`), direct 91-bit extraction → 7-word EFF phrase (no double-hash), and negative vectors for commitment mismatch. |
| `enroll_phone.json` | `agent1/enroll-phone` QR URI, `pk_hash_2`, self-signature, and `ApproverSet` epoch transition. |
| `approver_set.json` | Hash-chained epochs 1→2→3 (`prev_approver_set_hash`), split `approver_sig` vs `lease_sig`, `ApproverSetBox` AAD, and negative vectors for epoch skip, split-brain fork, `lease_sig` misuse on `AgentRelease`, and tombstone resurrection. |
| `vault_state.json` | `"agent-vault-state"` inner phone envelopes and `agent-state-manifest` anti-spoofing (rejection of extension-forged `kem1` items and rolled-back `"First time"` counters). |
| `request_envelope.json` | Exact `16,412 B` `body_ct` + `1,661 B` per-phone `key_box`, `runner_approver_epoch`, Class A `action_payload_bytes`, `SummaryField` 960 B & `agent_reason` 120 B caps, and AAD tamper failure. |
| `release_envelope.json` | Exact `34,397 B` `release_box` for Approve (Class A/B/C), Deny, and Deny+Pause; branched step 6 expiry checks (Class A/Deny `expires_at == 0` + 15s grace); cross-field consistency rejections. |
| `control_and_notice.json` | Exact `9,821 B` `RunnerControl` (`AgentStop`, `LeaseRefresh`, `AgentUnpause`) replay/timestamp rejection, and `16,412 B` `AgentNotice` (`Cancel`, `Result` + single-sig `AuditReceiptBody`, `HumanRequired`). |
| `wysiwys_digest.json` | Canonical `WysiwysHttp` (sorted headers, excluded headers), `profile_run` (with workspace hash), `totp_code`, `passkey_assert`, `ssh_login`, `git_sign` (`SSHSIG` `"git"` SHA-512), `mtls_handshake`, and `profile_pin`. |
| `graphql_policy.json` | Read-only queries, allowed/blocked mutations, APQ `extensions` rejection, `GET`/multipart/batch-array rejection, fragment cycle/node overflow, untyped inline fragment smuggling, alias write-cap charging, and `__schema` rejection. |
| `body_constraints.json` | JSON (`\uXXXX` duplicate-key rejection, BOM/trailing bytes, exact `i128`/decimal, array `/*`, Thompson NFA regex), `x-www-form-urlencoded` (Stripe refund cap + duplicate key rejection), `prefix/**` blocking exact `prefix`, segment-level path normalization (allowing `/releases/v2.1.0`), and `X-HTTP-Method-Override` rejection. |
| `standin_proxy.json` | Authority equality, header-only substitution, immediate `leak_blocked` outside auth header, trailer/CRLF rejection, `3×` Aho-Corasick overlap + 3-alignment base64/gzip/br scrubbing, and `pinnedLocal` IPv4/IPv6/transition/IMDS denylist. |
| `ipc_streaming.json` | `0x01` JSON control + `0x02` 64 KiB binary stream chunks, inline WYSIWYS step-up, `effectiveScope` narrowing, and `audit_chain.json` checkpoint-signed batch + OCSF export. |

### 11.2 Continuous Security & Conformance Gates

1. **CI Canary Gate (every PR):** Injects unique high-entropy fake secrets into a test vault, runs every SDK/MCP/CLI/browser action (including drop-in Octokit, Stripe form-encoded, SSE streaming, and OAuth2/GitHub App minted tokens), and scans all agent-observable outputs, browser disk/storage/SWs, stdout/stderr, workspace files, process `environ`/`cmdline`, server DB tables, and logs for raw, base64 (all 3 alignments), base64url, hex, URL-encoded, and gzip/chunk-split matches. Any single hit fails CI.
2. **Hostile Peer Suite:** Automated hostile agent, hostile server (MITM, split-brain `ApproverSet`, replay, envelope swap, delayed Stop), hostile API (decompression bomb, compressed secret reflection, cross-host redirect, DNS rebinding to `127.0.0.1` / `0.0.0.0` / `169.254.169.254` / `fd00:ec2::254`), hostile workspace (`.npmrc` `onload-script`, `.git/config`, symlink race), and hostile website (prompt injection, IdP cookie retention check, `javascript:` goto, cross-origin `<form action>`).
3. **Fuzzing:** Continuous `cargo-fuzz` targets for `padded()`, all `agent1` binary decoders, `ipc1` binary/JSON framing, GraphQL AST parser, JSON/form constraint evaluator, HTTP/1.1 & HTTP/2 proxy parser, and `agent-profile` arg validator.
4. **Phase 3 Dev Mock & SDK Testkit:** `klavidor-agent dev-mock` ships in Phase 3 for frictionless local development; `klavidor-agent-testkit` ships in Phase 6 with an in-process fake `ipc1` runner + programmable approver (`approve`, `narrow`, `deny`, `delay`, `revoke_mid_session`) for third-party CI.
