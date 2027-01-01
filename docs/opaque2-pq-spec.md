# Klavidor Post-Quantum Authentication Specification (`opaque2`)

> **Status:** the exchange is implemented in `kemlock-crypto`, and the server has the sign-in around
> it (section 4); the clients are not all built, and the admin setting is `off`. The independent review
> of 31 December 2026 passed section 4 for coding; the code that moves accounts (4.10) still needs its
> own review  
> **Date:** 2026-12-03, section 4 and status 2026-12-31  
> **Builds on:** [crypto.md](./crypto.md), [resilience-spec.md](./resilience-spec.md), [sig2-pq-spec.md](./sig2-pq-spec.md)
>
> **No released client makes accounts with it yet.** While `strong_sign_in` is `off`, the server makes
> no account with `opaque2`, moves none to it, and does not list it as a feature. Accounts use `opaque1`
> (`authProtocolVersion: 1`), and new ones an `sk2` Secret Key ([crypto.md](./crypto.md), "The Secret
> Key").
>
> Before it is offered:
> - section 4 has to be built in every client, and the code of 4.10 has to pass an independent review
>   before it is merged;
> - every client that reports `opaque2` among its features has to sign in, sign up, re-check a
>   password and move an account as section 4 says;
> - the admin setting stays `off` until then (4.12).

---

## 1. Purpose & Motivation

After upgrading key exchange (`kx1`: `ML-KEM-1024 + X25519`), vault encryption (`kem1`: `AES-256-GCM`), and signatures (`sig2`: `ML-DSA-87 + Ed25519`), the **only remaining classical-only asymmetric primitive** in Klavidor's core protocol is **`opaque1`** (`crates/kemlock-crypto/src/opaque.rs`), which uses **OPAQUE-3DH (RFC 9807) over Ristretto255**.

### 1.1 Concrete Quantum Threats Against `opaque1`

1. **Harvest Now, Decrypt Later (HNDL) on Login Traffic:**  
   If an adversary captures an `opaque1` login handshake (e.g., if TLS is classical or terminated at a compromised proxy), a future cryptanalytically relevant quantum computer (CRQC) running Shor's algorithm can break Ristretto255 in both:
   - the **TripleDH AKE** (recovering `session_key`), and
   - the **Ristretto255 OPRF** (recovering the server's OPRF key $k_s$ and the blinded input).
2. **Active Quantum Impersonation / MitM:**  
   A CRQC can forge Ristretto255 TripleDH authentication, allowing an active attacker to impersonate the server or hijack the session key.
3. **Grover's Algorithm on `sk1` (128-bit Secret Key):**  
   In [resilience-spec.md](./resilience-spec.md), `sk1` provides 128 bits of classical entropy. Against a quantum offline brute-force attack using Grover's algorithm (assuming a DB + OPRF key compromise), 128-bit keys drop to ~64-bit effective quantum security.

### 1.2 Design Philosophy (No Unstandardized Homegrown Lattice OPRFs)

While **ML-KEM-1024** (FIPS 203) and **ML-DSA-87** (FIPS 204) are standardized, **no IETF/CFRG or NIST post-quantum OPRF is standardized yet**. Rolling a custom lattice- or isogeny-based OPRF would introduce unacceptable cryptographic risk.

Instead, **`opaque2`** uses a **two-stage, crypto-agile design**:
* **Stage 2A (`opaque2`, implementable immediately using Klavidor's existing standardized primitives):**
  1. Replaces Ristretto255 TripleDH with a **Hybrid PQ-KEM Authenticated Key Exchange (`kx1` = ML-KEM-1024 + X25519)** plus **`sig2` server identity binding**.
  2. Runs the OPRF inside the **`kx1`-encrypted, transcript-bound channel**, completely eliminating HNDL exposure of the Ristretto255 OPRF transcript.
  3. Introduces **`sk2` (256-bit Secret Key)** so `authSecret` and `wrapKey` retain full **128-bit post-quantum (Grover-resistant)** offline security even if a CRQC completely breaks the OPRF key $k_s$.
* **Stage 2B (`oprf_suite = 0x02`, drop-in future upgrade):**
  * Reserves an explicit `oprf_suite` discriminator in the `opaque2` wire format and `opaque_epochs` metadata so a standardized CFRG PQ-OPRF can be swapped in later without changing the AKE, endpoints, or key-rotation architecture.

---

## 2. Cryptographic Primitives & Key Material

Sections 2 and 3 explain the design and leave out some lengths and labels. Build from the exact bytes in
section 4.2.

### 2.1 Server Epoch Keys (`Opaque2ServerSetup`)

Extending `opaque_epochs` ([resilience-spec.md §5](./resilience-spec.md)), each `opaque2` epoch holds:

| Field | Primitive / Size | Purpose |
| --- | --- | --- |
| `epoch` | `u32` | Monotonic epoch identifier (shared with `opaque_epochs`) |
| `oprf_seed` | 32 bytes | Per-epoch seed deriving per-user OPRF key $k_u = \text{HKDF}(\text{oprf\_seed}, \text{credential\_id})$ |
| `server_kx1_sk` | `kx1::PrivateKey` (96 B) | Long-term epoch hybrid KEM private key (`ML-KEM-1024 + X25519`) |
| `server_kx1_pk` | `kx1::PublicKey` (1,600 B) | Published in server descriptor & signed by server's `sig2` identity key |
| `fake_record_seed` | 32 bytes | Deterministic dummy envelope/salt generator for unknown accounts (anti-enumeration) |

* Sealed at rest under `ServerSeal` with purpose `"opaque2-setup-v1:<epoch>"` (same pattern as `OPAQUE_EPOCH_PURPOSE_PREFIX` in `adapters.rs`).
* Clients verify `server_kx1_pk` against the server's pinned **`sig2`** identity key (section 4.3; on a device's first sign-in, the key the server advertises, which the sign-in then proves).

### 2.2 Per-User Record (`opaque2_record`, Stored in DB)

```text
opaque2_record =
    u8(2)                       // protocol version = opaque2
  ‖ u8(oprf_suite)              // 0x01 = ristretto255-sha512 (Stage 2A)
  ‖ client_kx1_pk (1,600 B)     // client's static auth kx1 public key
  ‖ masking_key (32 B)          // masks envelope against passive DB/wire leakage
  ‖ envelope (220 B)            // AES-256-GCM: client_kx1_sk, server_kx1_pk hash, export_key
                                // 1,854 B in all
```

* **Client static auth key (`client_kx1_sk`, `client_kx1_pk`):** Generated freshly at registration/password-change (distinct from the account's vault `kx1` key in `private_keys.rs`).
* **Envelope encryption:** Encrypted under `randomized_pwd = HKDF-SHA512(ikm = oprf_output ‖ authSecret, salt = absent, info = "kemlock/v2/opaque2/envelope-key", L = 32)` with `AES-256-GCM`:
  * Plaintext: `client_kx1_sk (96 B) ‖ SHA3-256(server_kx1_pk) (32 B) ‖ export_key (64 B)` (192 B plaintext + 28 B AEAD overhead = 220 B).
  * Deriving `export_key` (64 B) via `HKDF-SHA512(randomized_pwd, "kemlock/v2/opaque2/export-key")` matches `opaque1`'s 64-byte `export_key` interface so `password_wrap.rs` needs **zero structural changes**.

### 2.3 Optional 256-Bit Secret Key (`sk2`) for Full Grover Resistance

To close the Grover margin on `sk1` (128-bit → 64-bit PQ), `opaque2` pairs cleanly with an optional **`sk2`** Secret Key (`secret_key_version = 2`):

* **Raw key material:** `secretKey` = **32 bytes (256 bits)** from CSPRNG.
* **Check tag:** 2 bytes = `SHA-256("kemlock/v3/sk-check" ‖ secretKey)[0..2]`.
* **Display format:** Prefix `KL2` + Crockford Base32 encoding of 34 bytes (272 bits → 55 chars, grouped in dashes), with QR code on the Emergency Sheet.
* **2SKD Derivation (`v3`):**
  ```text
  authSecret = HKDF-SHA512(
      ikm  = passwordKey (32) ‖ secretKey (32),
      salt = salt (16),
      info = "kemlock/v3/2skd-auth",
      L    = 32
  )
  wrapKey = HKDF-SHA512(
      ikm  = passwordKey (32) ‖ secretKey (32) ‖ exportKey (64),
      salt = absent,
      info = "kemlock/v3/password-wrap",
      L    = 32
  )
  ```
* `opaque2` works with `secret_key_version = 1` (`sk1`, 128-bit) **and** `secret_key_version = 2` (`sk2`, 256-bit), allowing independent rollout.

---

## 3. `opaque2` Protocol Flows

### 3.1 Registration (2 Messages, PQ-Protected)

1. **Client → Server (`POST /kem/v2/auth/register/start`):**
   - Client encapsulates to the server's pinned `server_kx1_pk`:
     `(ct_s, ss_s) = kx1.Encaps(server_kx1_pk)`
   - Client derives a registration transport key `k_reg = HKDF-SHA512(ss_s, info = "kemlock/v2/opaque2/reg-ch")` and encrypts `blinded_element` (OPRF request) under `AES-256-GCM(k_reg, aad = credential_id ‖ ct_s)`.
   - Sends `{ email, epoch, ct_s, sealed_oprf_req }`.
2. **Server → Client:**
   - Decapsulates `ss_s = kx1.Decaps(server_kx1_sk, ct_s)`, opens `blinded_element`, evaluates OPRF with $k_u$, and returns `sealed_oprf_resp` encrypted under `k_reg` (with distinct nonce/AAD).
3. **Client → Server (`POST /kem/v2/auth/register/finish`):**
   - Unblinds OPRF → `randomized_pwd` → generates `client_kx1` keypair, seals `envelope`, computes `export_key` → wraps `rootKey` (`password_wrap`).
   - Sends `{ opaque2_record, wrapped_root_key, ... }` (bound to `epoch`).

### 3.2 Login (3 Messages, Hybrid PQ-KEM AKE + Tunneled OPRF)

`opaque2` uses a **3-KEM Mutual AKE** over `kx1` (`ML-KEM-1024 + X25519`), inspired by KEM-based OPAQUE / Kyber-AKE:

1. **Message 1 — Client → Server (`POST /kem/v2/auth/login/start`):**
   - Client generates an ephemeral `kx1` keypair `(eph_c_sk, eph_c_pk)` and a 32-byte `client_nonce`.
   - Client encapsulates to the server's pinned static `server_kx1_pk`:
     `(ct_s, ss_s) = kx1.Encaps(server_kx1_pk)` (1,600 B ciphertext).
   - Derives `k_ch1 = HKDF-SHA512(ss_s, info = "kemlock/v2/opaque2/ch1" ‖ client_nonce)`.
   - Encrypts the OPRF `blinded_element` under `AES-256-GCM(k_ch1, aad = credential_id ‖ ct_s ‖ eph_c_pk)`.
   - Sends: `{ email, epoch, client_nonce, ct_s, eph_c_pk, sealed_oprf_req }`.

2. **Message 2 — Server → Client:**
   - Server decapsulates `ss_s = kx1.Decaps(server_kx1_sk, ct_s)`, opens `blinded_element`, and evaluates OPRF → `evaluated_element`.
   - Server generates 32-byte `server_nonce` and performs **two `kx1` encapsulations**:
     - `(ct_e, ss_e) = kx1.Encaps(eph_c_pk)` — **PQ forward secrecy** (ephemeral).
     - `(ct_c, ss_c) = kx1.Encaps(client_kx1_pk)` — **PQ client authentication** (only the client who can open `envelope` holds `client_kx1_sk`).
   - Server derives the master AKE secret:
     ```text
     transcript_2 = SHA3-256("kemlock/v2/opaque2/tr2" ‖ credential_id ‖ u32be(epoch)
                             ‖ client_nonce ‖ server_nonce ‖ server_kx1_pk
                             ‖ ct_s ‖ eph_c_pk ‖ ct_e ‖ ct_c ‖ masked_envelope)
     ikm          = ss_s (32) ‖ ss_e (32) ‖ ss_c (32)
     server_mac   = HMAC-SHA512(HKDF-SHA512(ikm, transcript_2, "kemlock/v2/opaque2/s-mac"), transcript_2)
     client_mac_k = HKDF-SHA512(ikm, transcript_2, "kemlock/v2/opaque2/c-mac")
     session_key  = HKDF-SHA512(ikm, transcript_2, "kemlock/v2/opaque2/session")
     ```
   - Encrypts `evaluated_element ‖ envelope` under `k_ch2 = HKDF-SHA512(ss_s ‖ ss_e, info =
     "kemlock/v2/opaque2/ch2" ‖ server_nonce)` and returns:
     `{ login_state_token, server_nonce, ct_e, ct_c, sealed_oprf_and_envelope, server_mac }`.
   - **Anti-enumeration:** For unknown accounts, the server deterministically derives a dummy `client_kx1_pk` and dummy `envelope` from `fake_record_seed` and completes identical `kx1` encapsulations so response size and timing match real accounts. The stand-in record is derived on every login, used or not, so that both cases do the same work.

3. **Message 3 — Client → Server (`POST /kem/v2/auth/login/finish`):**
   - Client decapsulates `ss_e = kx1.Decaps(eph_c_sk, ct_e)`.
   - Opens `evaluated_element ‖ envelope`, unblinds OPRF → `randomized_pwd`, decrypts `envelope` → recovers `client_kx1_sk`, verifies `SHA3-256(server_kx1_pk)` matches the pinned value inside `envelope`, and derives `export_key`.
   - Decapsulates `ss_c = kx1.Decaps(client_kx1_sk, ct_c)`.
   - Recomputes `ikm = ss_s ‖ ss_e ‖ ss_c`, `transcript_2`, and **verifies `server_mac` in constant time** (proving server holds `server_kx1_sk` and saw the exact transcript).
   - Computes `client_mac = HMAC-SHA512(client_mac_k, transcript_2 ‖ server_mac)` and sends `{ login_state_token, client_mac }`.
   - Server verifies `client_mac` in constant time and issues the session / DPoP-bound access token.

### 3.3 Security Properties Achieved

| Property | `opaque1` (Ristretto255) | `opaque2` Stage 2A (`kx1` + Tunneled OPRF + `sk2`) |
| --- | --- | --- |
| **Password hidden from server** | Classical (Ristretto255 OPRF) | Classical (Ristretto255 OPRF) — upgraded to PQ in Stage 2B |
| **Wire confidentiality (HNDL)** | Vulnerable (Shor breaks Ristretto255) | **PQ Category 5 (`ML-KEM-1024 + X25519`)** |
| **Forward secrecy** | Classical (Ristretto255 ephemeral) | **PQ Category 5 (`eph_c` `kx1` encapsulation)** |
| **Mutual authentication (AKE)** | Classical (TripleDH) | **PQ Category 5 (`ss_s` + `ss_c` + `server_mac`/`client_mac`)** |
| **Offline DB + OPRF-key breach** | Vulnerable to Argon2id cracking (`v1`) / 64-bit PQ (`sk1`) | **128-bit PQ (Grover-safe) with `sk2` (256-bit Secret Key)** |
| **Wire overhead per login** | ~480 B | ~6.6 KB (4 × 1,600 B `kx1` keys/ciphertexts + MACs/envelope) |

---

## 4. Signing in, moving accounts, and what a device remembers

This section is the contract for the server and for every client. It replaces the earlier section 4.
What is marked *new* here was not in the code of 2026-12-30. A rule marked **Decided here** settles something the plan left open.

### 4.1 Words, encodings and sizes

- `‖`, `u8`, `u32be`, `u64be` and `lp(x) = u32be(len(x)) ‖ x` are those of [crypto.md](./crypto.md).
  Labels are ASCII, with no terminator and no length in front unless `lp` is written.
- Binary JSON members are base64url without padding. A decoder refuses padding, other characters and
  a length other than the one given here. Requests refuse unknown members, except inside `device`.
- `cred` is the email, trimmed and lower-cased, as UTF-8 (`opaque::credential_id`).
- `jkt` is the RFC 7638 SHA-256 thumbprint of the device's DPoP key as base64url: 43 ASCII bytes. The
  server always takes it from the DPoP proof of the request in hand, never from the body.
- The **password input** of every part is the same 32 bytes: the auth secret for an account with a
  Secret Key, else the master key ([crypto.md](./crypto.md), "Which version a client uses").
- A **live epoch** is one whose keys the server has loaded. The **active epoch** is the newest one.
- The **stand-in** is what the server answers with when it has no usable record: a record derived from
  the epoch's secret seed and `cred`. A login against it never finishes.
- The **account mark** is `SHA-256(security_stamp (16) ‖ stored password record)`, 32 bytes; 32 zero
  bytes when there is no account or no record (`sealed.rs`, `account_mark`).
- The **identity key** is the server's long-term `sig2` public key. Rotating `server.key` only seals
  it again, so it stays the same.
- A device **remembers** the identity key per server address, and the **protocol pin**
  (`minAuthProtocolVersion`) and **Secret Key version pin** per server address and email.

| Value | Bytes |
| --- | --- |
| `kx1` public key, ciphertext, private key | 1,600, 1,600, 96 |
| Identity public key, its signature | 2,624, 4,691 |
| `opaque1` KE1, KE2, KE3 | 96, 320, 64 |
| `opaque1` registration request, response, upload | 32, 64, 192 |
| `opaque2` registration request, response, record | 1,664, 60, 1,854 |
| `opaque2` login request, response, finalization | 3,296, 3,608, 64 |
| Session key, export key, every MAC | 64 |

### 4.2 The exact bytes of `opaque2`

These are the bytes `crates/kemlock-crypto/src/opaque2.rs` makes and `test-vectors/opaque2.json` pins.
Sections 2 and 3 explain them in short; **where they differ, this one holds.** `L("x")` is the ASCII
label `"kemlock/v2/opaque2/x"`. `HKDF(ikm, salt, info, n)` is HKDF-SHA512, `-` meaning no salt.
`Seal(k, aad, m)` is AES-256-GCM as `nonce (12) ‖ ciphertext ‖ tag (16)` with a random nonce.

```text
key signature        = sig2.Sign(identity, context "opaque2-server-key",
                                 L("server-key") ‖ u32be(epoch) ‖ kx1_public)

registration request = u32be(epoch) ‖ ct_s (1600) ‖ Seal(k_reg, reg_aad, blinded (32)) (60)
  (ct_s, ss_s)       = kx1.Encaps(kx1_public of epoch)
  k_reg              = HKDF(ss_s, -, L("reg-ch"), 32)
  reg_aad            = L("reg-req") ‖ u32be(epoch) ‖ lp(cred) ‖ ct_s
registration answer  = Seal(k_reg, L("reg-resp") ‖ u32be(epoch) ‖ lp(cred) ‖ ct_s, evaluated (32)) (60)

randomized_pwd       = HKDF(oprf_output (64) ‖ password input (32), -, L("envelope-key"), 32)
export_key           = HKDF(randomized_pwd, -, L("export-key"), 64)
masking_key          = HKDF(randomized_pwd, -, L("masking-key"), 32)
envelope (220)       = Seal(randomized_pwd, L("envelope") ‖ lp(cred),
                            client_kx1_private (96) ‖ SHA3-256(kx1_public) (32) ‖ export_key (64))
record (1854)        = u8(2) ‖ u8(1) ‖ client_kx1_public (1600) ‖ masking_key (32) ‖ envelope (220)

login request        = u32be(epoch) ‖ client_nonce (32) ‖ ct_s (1600) ‖ eph_c_public (1600)
                       ‖ Seal(k_ch1, ch1_aad, blinded (32)) (60)
  k_ch1              = HKDF(ss_s, -, L("ch1") ‖ client_nonce, 32)
  ch1_aad            = L("ch1-req") ‖ u32be(epoch) ‖ lp(cred) ‖ ct_s ‖ eph_c_public
login response       = server_nonce (32) ‖ ct_e (1600) ‖ ct_c (1600)
                       ‖ Seal(k_ch2, ch2_aad, evaluated (32) ‖ masked_envelope (252)) (312)
                       ‖ server_mac (64)
  masked_envelope    = masking_nonce (32) ‖ (envelope XOR HKDF(masking_key, masking_nonce,
                                                               L("credential-pad"), 220))
  k_ch2              = HKDF(ss_s ‖ ss_e, -, L("ch2") ‖ server_nonce, 32)
  ch2_aad            = L("ch2-resp") ‖ u32be(epoch) ‖ client_nonce ‖ server_nonce
                       ‖ ct_s ‖ ct_e ‖ ct_c
  tr2                = SHA3-256(L("tr2") ‖ lp(cred) ‖ u32be(epoch) ‖ client_nonce ‖ server_nonce
                                ‖ kx1_public ‖ ct_s ‖ eph_c_public ‖ ct_e ‖ ct_c ‖ masked_envelope)
  ikm                = ss_s ‖ ss_e ‖ ss_c
  server_mac         = HMAC-SHA512(HKDF(ikm, tr2, L("s-mac"), 64), tr2)
  finalization       = HMAC-SHA512(HKDF(ikm, tr2, L("c-mac"), 64), tr2 ‖ server_mac)
  session_key        = HKDF(ikm, tr2, L("session"), 64)
```

The OPRF is RFC 9497 ristretto255-SHA512 in mode OPRF (0x00). `blinded` is Blind(password input);
`oprf_output` is Finalize(password input, blind, evaluated). A client refuses an `evaluated` equal to
its `blinded`.

The client accepts a response only when the envelope opens, the hash inside it is that of the
`kx1Public` it used, and `server_mac` verifies in constant time. Only then does it hold a finalization,
a session key and an export key. **Every client library must return the session key** (*new*:
`kemlock-wasm/src/session.rs` and core's `KmOpaque` and `KmOpaque2` wipe it today) and the caller
wipes it once the MACs of 4.6 are made and checked and the move key of 4.10 is derived.

### 4.3 Prelogin

`POST /kem/v1/auth/prelogin {email}` answers every email with the same members; only the salt differs.

```json
{
  "kdf": { "memoryKib": 65536, "iterations": 3, "parallelism": 4, "salt": "<16 B>" },
  "secretKeyVersion": 0,
  "opaqueEpoch": 3,
  "authProtocolVersion": 1,
  "oprfSuite": 1,
  "serverKx1Public": "<1600 B>",
  "serverKx1Sig": "<4691 B>",
  "serverIdentityPublic": "<2624 B>",
  "signIn": 2,
  "serverKeys": [
    { "epoch": 3, "kx1Public": "<1600 B>", "signature": "<4691 B>" },
    { "epoch": 2, "kx1Public": "<1600 B>", "signature": "<4691 B>" }
  ]
}
```

- `signIn` and `serverKeys` are *new* and **always present**, whatever the admin setting says (4.12):
  otherwise turning the setting off would lock out accounts that moved.
- `serverKeys` lists the **offered epochs**: every live epoch, newest first, at most 8. `signature` is
  the key signature of 4.2. A server that already has more than 8 offers the newest 8 (**Decided
  here**); the accounts on the others get the stand-in.
- The **advertised identity key** is `serverIdentityPublic` of this same answer, and the active epoch
  is `opaqueEpoch`, which must be the first entry of `serverKeys` (**Decided here**; a client no longer
  asks about a random address to learn the active key).
- The older members keep their values for older clients: `secretKeyVersion: 0`,
  `authProtocolVersion: 1` and the active epoch's key. They say nothing about the account.

**What a client checks before it sends anything** (**Decided here**: any failure stops the whole
sign-in; it never goes on with the entries that passed):

1. `signIn` is `2`. Missing, or any other value: go to 4.11.
2. `serverKeys` has 1 to 8 entries, epochs are integers from 1 to 2^32 − 1 in strictly falling order,
   every length is right and `opaqueEpoch` is the first epoch. Otherwise `unreadable`.
3. If the device remembers an identity key for this address, the advertised one is the same bytes.
   Otherwise `serverChanged` (*new*).
4. Every `signature` verifies under that key. Otherwise `unreadable`.

### 4.4 Start: `POST /kem/v2/auth/sign-in/start` (*new*)

No session. A DPoP proof is required, as at today's start.

```json
{
  "email": "a@example.com",
  "opaque1Request": "<KE1, 96 B>",
  "attempts": [
    { "epoch": 3, "clientNonce": "<32 B>", "ctS": "<1600 B>", "ephCPk": "<1600 B>",
      "sealedOprfReq": "<60 B>" }
  ]
}
```

- `attempts` has exactly one entry for each offered epoch, in any order (**Decided here**: exactly, so
  the request can't say which epoch the account uses). Each has its own fresh nonce, ephemeral key,
  encapsulation and blind. Its members are the fields of the login request in 4.2.
- `opaque1Request` is left out by a device whose protocol pin is 2, and sent by every other.
- Eight attempts are about 36 KB, well under the 2 MiB limit of a JSON body.

**Order on the server:**

1. Parse the body; the length limit of an email; the limit per source address (`429`).
2. Decode and length-check every part, then compare the epochs with the offered ones. One bad part
   refuses the whole request. This comes before anything is counted, read from the database or
   computed: a repeated, zero or ninth epoch, no attempts, or a wrong length is `400 invalid-request`;
   an epoch that isn't offered, or an offered one left out, is `409 sign-in-keys-changed` (*new*,
   **Decided here**).
3. Wait for a running write of the account's keys (`503 account-busy`), reserve one guess for the
   account and source, count the start. One request is one guess, whatever its number of parts: only
   one part can fit the account.
4. Read the account, its stored protocol and epoch. An unknown email runs the same reads.
5. Answer every part. The account's record is used only by the part with its protocol and, for
   `opaque2`, its epoch. Every other part uses the stand-in of its epoch, and **every `opaque1`
   stand-in is under the active epoch**. The `opaque1` part of a protocol 1 account runs under that
   account's epoch. An account whose epoch isn't live, or whose record doesn't parse, gets the
   stand-in everywhere (**Decided here** for the record; the server logs both). Each part does the
   same work: the stand-in is derived whether or not it is used.
6. Seal the login state and answer.

A part whose GCM tag, point or ciphertext doesn't open is `400 invalid-request` for the whole request.
The reserved guess is given back, since nothing was answered.
That depends only on what the caller sent, never on the account.

The rule of step 5 holds at **every** start endpoint, `/kem/v1/auth/opaque/start` and
`/kem/v2/auth/login/start` included. Today they answer an error for an account on an epoch that isn't
live, and for a protocol 2 account asked under another epoch, where an unknown email gets a normal
answer (`sign_in.rs`, `start` and `start_v2`): that tells accounts apart and is fixed with this.

```json
{
  "loginState": "<sealed, opaque to the client>",
  "opaque1Response": "<KE2, 320 B>",
  "answers": [
    { "epoch": 3, "serverNonce": "<32 B>", "ctE": "<1600 B>", "ctC": "<1600 B>",
      "sealedOprfAndEnvelope": "<312 B>", "serverMac": "<64 B>" }
  ]
}
```

`opaque1Response` is there exactly when `opaque1Request` was. `answers` has the epochs of `attempts`
in the same order; a client refuses anything else as `unreadable`.

### 4.5 The sealed login state

Sealed with `server.key` under the purpose **`sign-in-both`**, so neither older finish nor any
re-check opens it, and this finish opens none of theirs.

```text
u8(1) ‖ u64be(expires_at, Unix seconds) ‖ lp(cred) ‖ lp(jkt) ‖ account_mark (32)
‖ u8(n) ‖ n × ( u8(protocol) ‖ u32be(epoch) ‖ lp(server's login state for this part) )
```

`n` is 1 to 9. For protocol 1 `epoch` is written as 0: finish needs only the protocol, and a changed
record shows in the account mark. The length depends only on `cred` and on which parts were asked. It
lasts 5 minutes (`challenge_ttl`) and is **spent at the first finish that
opens it, whatever the result**. The memory of spent states is that of today's open sign-ins, per
server process.

### 4.6 Finish: `POST /kem/v2/auth/sign-in/finish` (*new*)

**The client first** tries the `opaque2` answers from the newest epoch to the oldest, then
`opaque1Response`, and stops at the first that finishes (**Decided here**: this order). If none does,
the sign-in failed: it sends no finish, and says `wrongPassword`.

```text
deviceMac = HMAC-SHA512(session_key, "kemlock/v2/sign-in/device" ‖ jkt)
```

with the session key of the part that finished, `opaque1`'s being RFC 9807's `session_key`.

```json
{
  "email": "a@example.com",
  "loginState": "<as answered>",
  "protocol": 2,
  "epoch": 3,
  "finalization": "<64 B>",
  "deviceMac": "<64 B>",
  "device": { "id": "<uuid, optional>", "name": "Phone", "clientFeatures": ["opaque2"] },
  "deviceProof": { "publicKey": "<2592 B>", "signature": "<4627 B>" }
}
```

`deviceProof` is the second device key's, optional, of purpose 1 with `loginState` as its subject
([crypto.md](./crypto.md), "Device proofs").

`epoch` is present exactly when `protocol` is 2. `clientFeatures` is sent only to a server that lists
the feature `client-features`; the other `device` members are today's.

**Order on the server:**

1. Shape: protocol 1 or 2, `epoch` as above, both MACs 64 bytes, and the two lengths of a
   `deviceProof`. Else `400 invalid-request`.
2. Open the login state; check its expiry and that its `cred` is this email's. Else
   `400 invalid-request`.
3. Wait for a running write of the account's keys (`503 account-busy`), verify a `deviceProof` that
   was sent (`401 device-proof-invalid`, with nothing used up, so no tokens, second step or move grant),
   then spend the state. Already spent: `400 invalid-request`.
4. The pair (`protocol`, `epoch`) is in the state. Else `400 invalid-request`.
5. Reserve one password attempt for the account.
6. All of these, or the one answer `401 unauthorized`, counted as one wrong password: the state's
   `jkt` is this proof's; `finalization` verifies; `deviceMac` verifies in constant time under the
   session key and this proof's `jkt`; the account exists; its stored protocol, and for protocol 2 its
   epoch, are this pair; the account mark is unchanged. A pair that isn't the account's is a `401`
   like any other, so it doesn't tell the protocol (**Decided here**).
7. The checks of today, in today's order and with today's answers: disabled, email unconfirmed, being
   deleted, single sign-on required, web vault turned off.
8. Tokens, or a second-step challenge. **Nothing is issued before step 6 has passed.**

The answer is today's sign-in answer with two more members:

```json
{
  "status": "signed_in",
  "tokens": { "…": "…" },
  "identity": { "publicKey": "<2624 B>", "mac": "<64 B>" },
  "moveGrant": "<sealed, optional>"
}
```

```text
identity.mac = HMAC-SHA512(session_key, "kemlock/v2/opaque2/identity" ‖ publicKey)    protocol 2
identity.mac = HMAC-SHA512(session_key, "kemlock/v2/opaque1/identity" ‖ publicKey)    protocol 1
```

`identity` is in every success, `signed_in` and `two_factor_required` alike (**Decided here**, so the
device can check it before it hands over a second step). `moveGrant` comes with tokens only, so after a
second step it is in that step's token answer (4.10). `rekeyOpaqueEpoch` is given only to a protocol 1
account, never beside a `moveGrant` nor on the first answer when the second step will bring one, and
not while a change of address waits, because the write it asks
for would cancel that change (**Decided here** for the last).

**The client then**, before it uses a token or asks for a second step:

1. `identity` is there, both lengths are right, and `mac` verifies in constant time.
2. `publicKey` is the advertised key of 4.3, byte for byte (and so the remembered one, if any).
3. If either fails: `serverChanged`. It drops the tokens, tries to sign the new session out without
   waiting for the result, and remembers nothing (**Decided here** for the sign-out).
   It signs out only if it sent no `device.id`; otherwise it just drops the tokens.
4. It remembers the identity key if it had none, and after `protocol: 2` sets the protocol pin to 2.
   It does so at once, also when a second step is still owed (**Decided here**: the server has proven
   itself by then). After `protocol: 1` it remembers the identity key and **no** pin.
5. The Secret Key version pin is set as today.

The web vault makes every check and remembers nothing: the server serves its code.

`test-vectors/sign-in.json`, made by `kemlock-crypto`, pins `deviceMac`, both `identity.mac`, `move_key`
and `recordMac`. Every client tests against it.

### 4.7 Errors, and what the client does

| Answer | When | Client |
| --- | --- | --- |
| `400 invalid-request` | Malformed, expired or spent | Starts over once from prelogin if the login state may have run out; then shows a general failure |
| `401 unauthorized` | Finish, step 6 | Starts over **once** from prelogin: the client had already checked the password against the server's answer, so the account changed since, as when another device moved it. A second time: `wrongPassword` |
| `401` with a DPoP nonce | As today | Repeats once with the nonce. The proof is refused before the state is spent |
| `409 sign-in-keys-changed` | Start, step 2 | Repeats prelogin, its checks and the start **once**. A second time: "try again later" |
| `429 rate-limited` | As today | Waits `retryAfter` |
| `503 account-busy` | As today | Repeats after `Retry-After` |
| `403` (`account-disabled`, `email-not-confirmed`, `account-being-deleted`, `sso-required`, `web-vault-disabled`) | Finish, step 7 | As today. Remembers nothing, since no `identity` came with it |
| `404` or `405` at start | A server that lost the endpoint since prelogin | Repeats prelogin once, then 4.11 |
| Lost connection at finish | | Starts over; the state may be spent |

Issues of core's `KmSignInIssue`: `serverChanged` is *new*, `serverKeyUnknown` goes, `downgrade` stays
for 4.9 and 4.11. A `wrongPassword` on a device with a protocol pin also carries that fact, so that the
screen can offer "Server was restored" (4.11). It never tells which parts failed.

### 4.8 The older endpoints

- `/kem/v1/auth/opaque/{start,finish}` stay for released clients. The finish has no `deviceMac`, no
  `identity` and no `moveGrant`.
- `/kem/v2/auth/login/start` stays, for re-checks (4.9) and rolled-back servers (4.11).
- `/kem/v2/auth/login/finish` stays and **requires `deviceMac`** (*new*, same label), and answers
  `identity` (**Decided here**). Releases 0.2.1 to 0.5.2 could answer protocol 2 at prelogin, but the
  web vault they served never signed in through it, and a client that sends no `deviceMac` is now
  refused. So stripping `signIn` gains nothing against a device with a protocol pin: its
  fallback carries no `deviceMac` and is refused with `400`. A device without one falls back to
  `opaque1`, as in 4.14.
- None of them gives a `moveGrant`.

### 4.9 A signed-in device: re-checks, password changes and the account's keys

**Which protocol.** Before each re-check the device fetches `GET /kem/v1/account/profile` anew, since
another device may have moved the account, and takes `authProtocolVersion` and `opaqueEpoch` from it,
never from prelogin. A protocol below the device's pin is `downgrade` and nothing is sent.

**The re-check.** Protocol 1: `POST /kem/v1/auth/opaque/start`. Protocol 2:
`POST /kem/v2/auth/login/start` with the account's epoch and that epoch's `kx1Public` from
`serverKeys`, checked as in 4.3 against the remembered identity key, or against the advertised one if
the device remembers none. In the second case the envelope proves the key: it opens only with the
password, and holds that key's hash. The device sends `loginState` and `finalization` to the route it
wants to use, exactly as today. Every route that takes them (step-up, erasing the account, changes of
password and address, replacing keys, the Secret Key copy, turning second steps on or off) opens the
state of the **account's** protocol and refuses the other.

If the account's epoch isn't in `serverKeys`, the device says "sign in again".

**A new password record** (change of password or address, a key replacement with a new Secret Key)
keeps the account's protocol and is made under the active epoch. For protocol 2 it is registered only
to an active `kx1Public` that is

- signed by the identity key the device remembers, or
- the very key the re-check just before has proven, when the account's epoch is the active one.

Otherwise the device says "sign in again" and makes nothing. A changed identity key is `serverChanged`.

These routes **never move an account from protocol 1 to 2** (**Decided here**): only 4.10 does, since
it alone checks the other devices and tries the new record first. The server answers
`400 opaque2-not-offered`. Protocol 2 to 1 is refused with `400 invalid-request`, always.

**A first password** keeps the stored protocol, which is 1 unless the account had moved before. For
protocol 2 with no remembered identity the advertised key is used, as at sign-up (**Decided here**).
It remembers nothing. As at sign-up, a false server could take this record; 4.14 says so.

**`GET /kem/v1/account/keys`** gains `authProtocolVersion` and `opaqueEpoch` (*new*), present when the
account has a password record. If they differ from what the device just signed in with, another device
moved the account in between and `wrappedRootKey` belongs to the new record. The device then runs
**one** re-check start with them, finishes it locally, sends no finalization, and opens the wrap with
that export key. If that fails it says "sign in again"; it doesn't say the vault is damaged.

**Replacing the account's keys** keeps protocol, epoch and record unless a new Secret Key is made with
them. `NewRecords` gains `auth_protocol_version: u8` (*new*); the install writes 1 today.

### 4.10 Moving an account

The wrap of the root key contains the export key, so record and wrap change together. Password, root
key, Secret Key and its version, KDF settings, salt and security stamp all stay, and other devices stay
signed in. The device does it by itself after a sign-in and shows nothing.

**When a `moveGrant` is given.** Only for a sign-in through 4.6 whose **first step was the password**,
whichever second step finished it. Never for single sign-on, a passkey, an approval or a session. The
second-step challenge therefore carries the move key below and the account mark checked at finish, when
its first step was such a sign-in (*new*); a challenge without them brings no grant. A grant is given
only if the account's mark is still that one, and carries that mark. And all of these hold:

- the account has a password record, its home is this server, it isn't disabled or being deleted;
- no change of address waits;
- the active epoch is offered; and
- either the account has protocol 1, the setting is `everyone`, and
  `all_support(user, "opaque2", now − 90 days)` is true, counting the device that signs in;
- or it has protocol 2 on an epoch older than the active one, **under any setting**.

**The move key** ties the new record to the password sign-in that earned the grant (**Decided here**, see
"Someone in between"). Both sides derive it at finish from the session key; the device keeps it over a
second step, in memory only, and wipes it when the move ends or none begins.

```text
move_key  = HMAC-SHA512(session_key, "kemlock/v2/account-move/key")
recordMac = HMAC-SHA512(move_key, "kemlock/v2/account-move/record" ‖ u32be(epoch) ‖ u32be(keyVersion)
                                  ‖ lp(upload) ‖ lp(wrappedRootKey))
```

`test-vectors/sign-in.json`, made by `kemlock-crypto`, pins `deviceMac`, both `identity.mac`, `move_key`
and `recordMac`. Every client tests against it.

**The three sealed values** share these rules. Each has its own purpose and the expiry of the grant:
the whole move ends **5 minutes** after it was given (**Decided here**). Each is bound to the account,
the device key and the account mark.

```text
bound   = u8(1) ‖ u64be(expires_at) ‖ account id (16) ‖ lp(jkt) ‖ account_mark (32)
grant   = bound ‖ random (16) ‖ move_key (64)                      purpose "account-move-grant"
ticket  = bound ‖ random (16) ‖ move_key (64) ‖ u32be(epoch)       purpose "account-move-ticket"
pending = bound ‖ u32be(epoch) ‖ u32be(key_version) ‖ lp(record) ‖ lp(wrapped_root_key)
          ‖ lp(server's login state of the trial)                  purpose "account-move"
```

A grant is spent by start and a ticket by prove, on first use, whatever the result. `pending` isn't
spent, so that a commit whose answer was lost can be sent again. All three routes need the session's
access token and DPoP proof, whose account and `jkt` must be those of the sealed value, run on the
account's home only, and count against the limit of proofs per source address. A sealed value that is
malformed, expired, spent, or of another account or device key is `400 invalid-request`. Start and prove
also check the account mark and that a grant could be given now, else `409 account-changed`; commit
checks these inside its transaction, because a repeated commit finds them changed by the first.

**The device needs a proven identity key**: the one of step 4 in 4.6, from this very sign-in. It
registers only to the active epoch's `kx1Public` that this key signed. No proven identity, no move.

1. **`POST /kem/v2/account/sign-in/start`** `{grant, request}`. `request` is a registration request of
   4.2 (1,664 B) for the active epoch. Answer: `{epoch, response, ticket}`, `response` 60 B. The device
   checks that `epoch` is the one it asked for.
2. The device makes the record with the same password input, and wraps the root key it holds with the
   new export key, with the wrap format, account id and key version the account has now. It makes a
   login request of 4.2 for the same epoch.
3. **`POST /kem/v2/account/sign-in/prove`** `{ticket, upload, wrappedRootKey, keyVersion,
   loginRequest, recordMac}`. The server checks the lengths (1,854, 92, 3,296 and 64 B), `recordMac` in
   constant time (else `400 invalid-request`), that the record parses, both epochs, and that
   `keyVersion` is the account's. It answers `loginRequest` against `upload`, not against the stored
   record: `{pending, loginResponse}`, the latter 3,608 B. **Nothing is stored.**
4. The device finishes this trial sign-in, opens **the wrap it sent** with the trial's export key, and
   compares the result with the root key it holds, in constant time. If anything differs it stops.
   The trial remembers nothing.
5. **`POST /kem/v2/account/sign-in/commit`** `{pending, finalization}` → `204`. The device sets the
   protocol pin only now, or at its next sign-in with `protocol: 2`.
6. The device wipes the password input, move key, export keys and trial secrets, also when the move
   stopped.

**Commit on the server.** It opens `pending`; checks its expiry, account and device key; verifies
`finalization` against the trial's login state (else `400 invalid-request`; not a `401`, which would
start a token refresh, and not counted as a wrong password: **Decided here**); then, inside
`writing_keys` and **in one transaction**:

1. read the account and take the lock the install of new keys takes;
2. if record, wrap, protocol 2 and epoch are already exactly those of `pending`, answer `204`;
3. otherwise the account mark and key version must be those of `pending`, no change of address waits,
   the vault's home is this server, the account isn't disabled or being deleted, `epoch` is still the
   active one, and the change goes up: from protocol 1 to 2, or to a higher epoch;
4. write record, wrap, protocol 2 and epoch, on the condition that the row hasn't changed since it was
   read. It also sets `updated_at`, the condition other writes of the account depend on. Nothing else
   is written; a waiting change of address is not deleted.

If a check of step 3 or the condition fails nothing is written, and the answer is `409
account-changed`. After the transaction it writes the audit event `account.sign_in_moved` (device, no
address, no detail) and tells the replication job. No mail is sent. A replica gets the new wrap and
**keeps no password record** of its own, as after any change of the wrap.

| Answer | Client |
| --- | --- |
| `204` | Sets the pin |
| No answer to a commit | Sends the same commit once more. Still none: leaves it |
| `401`, for an expired access token or a DPoP nonce | Refreshes and repeats once |
| Anything else, at any step | Drops everything and says nothing. The account works as before; the next sign-in may bring a new grant |

If the commit did go through and the device never learnt it, its next sign-in tries both protocols and
finishes with protocol 2. The mark changes with the record, so a sign-in of another device that was
half done at that moment gets one `401`, and works when tried again.

**Someone in between.** A DPoP proof covers the method, address and access token, not the body. Someone
who can change the traffic could otherwise put their own record in a request of the device, and sign in
with it later. `recordMac` stops that: it needs the session key of a sign-in with the right password,
which only the device and the server have. They can only make the move fail.

### 4.11 Rolled-back, restored and replaced servers

**A server without `signIn: 2`** is an older release.

- A device with no protocol pin signs in with `opaque1` as today, and remembers nothing.
- A device with a protocol pin **never uses `opaque1`**. It uses `/kem/v2/auth/login/{start,finish}` for
  the active epoch with prelogin's `serverKx1Public`, only if `serverIdentityPublic` is the key it
  remembers and `serverKx1Sig` verifies under it. Without those members, `downgrade`. It sends no
  `deviceMac`, which old servers refuse, gets no `identity`, and changes nothing it remembers.
- An account on an older epoch, and a new device of an account that moved, can't sign in until the
  server is upgraded again. The release notes must say so.
- Re-checks work when the account's epoch is `opaqueEpoch`; otherwise "sign in again" (**Decided
  here**).

**A server restored to a copy from before the move** has `signIn: 2` and an account on protocol 1. A
pinned device sends no `opaque1Request`, so all it sees is a wrong password. The screen then says, for
devices with a pin only:

> Wrong email or password. If your server was just restored from a backup, choose Server was restored.

> Only continue if you, or the person who runs this server, restored it. If someone is pretending to
> be your server, continuing makes your password easier to attack.

with the buttons "Cancel" and "I restored it". Only the second calls `forgetServerProof(server,
email)`, which removes, for this account, the protocol pin and the Secret Key version pin, including
the ones that wait on a change of address. It **keeps the identity key and the Secret Key**. The next
sign-in offers the held key, another key, or none, and sends `opaque1Request`. Nothing removes a pin by
itself, and the server can't ask for it.

**A server whose identity key changed** is `serverChanged`. The way out is a separate action, "This
server was set up again", which forgets the identity key for every account on that server and nothing
else. The two are separate so that a restored backup never makes a person accept a new identity.

### 4.12 Sign-up, and the admin setting

`strong_sign_in` is `off`, `new-accounts` or `everyone`, and `off` until every client can use this. It
governs **only** new accounts and moves from protocol 1. Accounts on protocol 2 go on signing in,
changing their password and moving to newer epochs under `off`. The server lists the feature `opaque2`
unless it is `off`.

A client that supports it makes a protocol 2 account when the feature is listed:

- `POST /kem/v2/auth/register/start` `{email, epoch, request, setupGrant?, inviteToken?}` answers
  `{epoch, sealedOprfResp, response}`; the last two are the same 60 B.
- `POST /kem/v2/auth/register/finish` takes `{userId, email, name?, upload, kdf, publicBundle,
  bundleSignature, sealedPrivateKeys, wrappedRootKey, secretKeyVersion: 2, sealedSecretKey?,
  opaqueEpoch, setupGrant?, inviteToken?}` and answers `{userId, admin, emailConfirmationRequired?}`:
  **no tokens**, the client signs in next. `sealedSecretKey` is *new*, with the rules of the `v1`
  sign-up. The older split members (`ctS` and `sealedOprfReq`, `opaque2Record`) are accepted too.
- The key is the active `kx1Public`, checked as in 4.3. A device that remembers an identity key for
  this server uses that one; otherwise the advertised one is all there is.
- **Sign-up remembers nothing.** The first sign-in does.
- With the setting `off`: `400 opaque2-not-offered`, and the client makes a protocol 1 account.

### 4.13 Epochs

- `klavidor-cli opaque-epoch rotate` makes a new active epoch.
- `opaque-epoch purge <epoch>` stays as it is: it removes an epoch that **no** account uses, and
  refuses otherwise.
- There is no `retire` yet. `rotate` refuses a ninth live epoch, names the oldest and lists the
  accounts on it; then `purge` removes it. Each person changes their master password, which moves the
  account. Signing in alone isn't always enough: an `opaque1` account doesn't move while its client
  owes a second step or ignores `rekeyOpaqueEpoch`, or while a change of address waits. A disabled
  account is enabled first, and only accounts nobody needs are deleted. `retire` may be added only
  together with a route that gives such an account a new password.
- `rotate` and `purge` take effect when the server is restarted, on every replica. While replicas
  differ, a start can meet `409 sign-in-keys-changed`.

### 4.14 What this doesn't protect against

- **A quantum computer in an active attack.** The OPRF is still ristretto255. Whoever starts a sign-in
  with an email and has a quantum computer can compute that account's OPRF key from the answer. The
  masked envelope in the same answer then tells a right guess from a wrong one, offline and without
  limit. Only the 256-bit Secret Key stops that: a guess of the password alone tests nothing.
- **Traffic recorded before an account moved** stays open to guessing for the password of that time.
  A new password doesn't take that back, so one used elsewhere must be changed there too.
- **A false server at the first sign-in on a device**, which has nothing to compare with yet, can test
  one password per part: at most 9. If one is right it is believed, and its identity key remembered. A
  device that remembers the identity key but has no protocol pin gives it one guess per try, through
  the `opaque1` part. A device with the pin gives it none. A Secret Key defeats all of it.
- **An identity key learnt through `opaque1`** is only as strong as `opaque1`: someone with a quantum
  computer in the connection at that moment could plant another.
- **After the sign-in keys are renewed**, repeated probes can tell protocol 1 accounts that haven't
  signed in since. Their `opaque1` answers stay under the old epoch while unknown and moved ones change.
  It ends when they move, or when the old sign-in is removed. Nothing else in an answer tells the
  protocol: every email gets the same members and sizes, and the same work.
- **The older `opaque1` finish** has no `deviceMac`: someone in between can still bind such a sign-in
  of an old client, or of a new one without a protocol pin whose prelogin answer lost `signIn`, to
  their own device key.
- **New records sent after a re-check** (password, address, key replacement, re-key) have no
  `recordMac`. Someone who can change the traffic can swap them, as today.
- **A first password on protocol 2**, on a device that remembers no identity key, goes to the advertised
  key. It remembers nothing. As at sign-up, a false server could take this record.
- **Whoever has the database and `server.key`** can answer as the server and test guesses offline. That
  is unchanged.
- **Spent states, grants and tickets** are remembered per process, so several replicas could each accept
  one once ([THREAT-MODEL.md](../THREAT-MODEL.md), N4). It gains nothing: a login state is bound to the
  device key by `deviceMac`, and a move to its sign-in by `recordMac`.

**The three questions of the review.** Checking the server's key only when the first message is
answered reveals nothing about the password beyond the guesses above. A false server that doesn't know
the password can't make a device remember a wrong identity key, at sign-in (4.6) or during a move
(4.10). The answers don't reveal the protocol, except as said for renewed keys.

---

## 5. Verification & Test Plan

1. **Unit & cross-backend tests (`kemlock-crypto`):**
   - `opaque2` full registration + login round-trip on both `aws-lc` and `rustcrypto` backends.
   - Wrong password, wrong `sk2`, tampered `ct_s` / `ct_e` / `ct_c`, tampered `server_mac` / `client_mac`, and mismatched `server_kx1_pk` pinning all fail cleanly.
   - Anti-enumeration test: unknown-email `login/start` returns identical byte lengths and valid `kx1` ciphertexts.
2. **Deterministic test vectors (`kemlock-vectors`):**
   - Pin `opaque2` transcript hashes, MACs, envelope layout, and `sk2` encoding across Rust, WASM, and Dart.
3. **Server integration tests (`kemlock-server`):**
   - `opaque1` → `opaque2` account upgrade without re-encrypting vault items.
   - Rejection of `opaque2` → `opaque1` downgrade at both server and client pinning layers.
   - Epoch rotation (`opaque_epoch` N → N+1) with `Opaque2ServerSetup`.
4. **The combined sign-in (section 4), to be written with it:**
   - Answers for an unknown email, a protocol 1 and a protocol 2 account have the same members and sizes,
     and run the same number of OPRF, KEM and database operations.
   - Each check of 4.3, 4.4 and 4.6 fails alone, with the answer given there. A wrong `deviceMac` gets no
     token and no challenge. A wrong or missing `identity` leaves nothing remembered.
   - `test-vectors/sign-in.json` holds in Rust, WebAssembly and Dart (4.6).
5. **The move (4.10), to be written with it:** a grant, ticket or `pending` of another account, device
   key or mark is refused, and so is a record without the right `recordMac`; a grant and a ticket work
   once; keys replaced, a change of address or a new epoch during the move make the commit fail and
   leave the old record; a repeated commit answers `204`; a false server can't receive the new record;
   a replica gets the new wrap and keeps no password record;
   `a_password_changed_during_the_second_step_brings_no_grant`.
