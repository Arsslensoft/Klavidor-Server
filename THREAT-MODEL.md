# Threat model: Klavidor Server
<!-- threat-model-format: 1 -->

## System
Klavidor Server is a self-hosted, end-to-end encrypted sync server for Klavidor apps, browser extensions, and Amethystora Vault. It ships as a static Rust binary (`klavidor-server`, axum/SeaORM over SQLite/PostgreSQL/MySQL) with an embedded precompressed React/TypeScript/WASM web vault and admin console (`web/`), a companion administration CLI (`kemlock-cli`), container images (`docker/`), and deployment templates (`deploy/`).
The server listens on plain HTTP behind an operator-managed TLS reverse proxy or tunnel (`KEMLOCK_DOMAIN`, `KEMLOCK_TRUSTED_PROXIES`), serves multi-user personal vaults and shared Spaces over `/kem/v1`, `/kem/v2`, `/admin/v1`, and `/fed/v1`, and stores ciphertext and metadata only (zero vault-key escrow). Internet-exposed behind a reverse proxy by default, with open sign-ups off (`KEMLOCK_SIGNUPS_ALLOWED=false`) and optional OIDC SSO, federation, push relay, and HIBP breach lookups off by default (assumed).
Agent access (`/kem/v1/agents/*`, `docs/agent-access.md`) is off unless the operator sets `KEMLOCK_AGENT_ACCESS_1=true`, and then each account turns it on for itself.
Does not ship: `crates/kemlock-loadgen`, `perf/`, `test-vectors/`, `web/e2e/`, `web/e2e-sso/`, `deploy/e2e/`, `tools/sso-gate/`, `crates/*/fuzz/`, and `crates/*/tests/`.

## Principals
- P1 Internet anonymous client: Unauthenticated caller reaching HTTP/WebSocket routes, web vault SPA, `/kem/v1/webauthn`, `/kem/v1/send-access/*`, and `/fed/v1/*`. Controls: HTTP headers, paths, query strings, JSON/binary bodies, DPoP proofs, OPAQUE/SSO/Send payloads, WebSocket frames. Trusted for: nothing.
- P2 Authenticated vault user: Account holder with a DPoP-bound access token (`Authorization: DPoP` + matching device key) for a confirmed, non-deleted account. Controls: encrypted items, `KMA1` attachments, Sends, devices/2FA/passkeys/recovery kit, UnifiedPush endpoint URLs, HIBP lookup emails, space actions within granted roles, client-side vault imports. Trusted for: their own vault, devices, Sends, and authorized space collections only.
- P3 Space owner / admin / manager: Authenticated user (`P2`) holding elevated role or collection rights in a Space. Controls: membership, roles, groups, collections, policies, signed space-chain appends, and key-replacement rewrites. Trusted for: administering only Spaces where they hold that role (and only on the home server when federated).
- P4 Federated peer server: Another Klavidor Server paired via CPace and pinned by `sig1` identity key. Controls: signed CBOR descriptors, handshake hellos, sealed session frames, change/home/promotion/key records, blob chunks, replicated Sends/events, advertised peer addresses. Trusted for: relaying ciphertext and home records for mutually consented federated vaults within its role and epoch fence; never trusted to decrypt vaults, forge writer signatures, self-promote silently under `hold`, or direct outbound requests to private/IMDS networks.
- P5 External identity, mail, push, and breach providers: Configured OIDC IdP, DNS TXT records, SMTP relay, APNs / optional push relay, and HIBP API. Controls: OIDC tokens, JWKS, back-channel logout tokens, DNS responses, outbound HTTP responses. Trusted for: SSO identity assertions within verified-domain and email-verification rules (never vault keys) and opaque sync nudges.
- P6 Server administrator: Account with admin role AND confirmed two-step authentication (`is_effective_admin`), presenting a fresh `Step-Up-Token` for writes. Controls: `/admin/v1/*` and `/admin/v1/federation/*` APIs. Trusted for: server configuration, user lifecycle, federation pairing/consent/promotions, and metadata administration; never decrypting user vaults.
- P7 Host operator and release maintainer: Controls `KEMLOCK_*` environment variables, `kemlock.toml`, `server.key`, `/data`, database, reverse proxy, `klavidor-cli` commands, and GitHub release tags/workflows. Trusted for: host isolation, TLS termination, `server.key` custody, and release signing.
- P8 Paired agent runner: A machine that a user paired from their phone, holding a DPoP key and `klv_ra_*` tokens. Controls: sealed requests, notices and results, cancels and wake-ups. Trusted for: only `/kem/v1/agents/runner/*` and live nudges of its own account; never vault, device or account routes.

## Assets
- A1 Vault plaintext and client keys: End-to-end encrypted items, `KMA1` attachments, Send payloads, wrapped root keys, and client signing keys (compromise of web vault origin or `/kem/v1/webauthn` exposes client-side secrets).
- A2 Authentication and session authority: OPAQUE/OPAQUE2 server setups, the access-token MAC key (derived from `server.key`), DPoP key bindings, refresh tokens, security stamps, 2FA/WebAuthn/passkey credentials, SSO links, and admin step-up tokens.
- A3 Server master key (`server.key`) and sealed secrets: 32-byte key protecting `*.sealed` files, DB-stored TOTP/SSO/SMTP/push-relay secrets, DPoP nonce HMAC key, and backup `manifest.mac` key.
- A4 Tenant, space, and federation isolation: Per-user vault boundaries, Space role/collection/signed-chain ACLs, federated home-epoch fences, and writer-signature / anti-rollback guarantees.
- A5 Host network, filesystem, and availability: Internal/LAN/IMDS network isolation (SSRF boundary), `/data` and database integrity during backup/restore, and CPU/memory/FD availability.
- A6 Release and web-bundle supply chain: Signed multi-arch binaries, standard/FIPS container images, embedded WASM/JS web vault, SBOMs, and SLSA provenance.

## Wanted
- W1 Authentication bypass, account takeover, or session hijacking (forging/replaying DPoP proofs or tokens, bypassing 2FA/WebAuthn/email-confirmation/SSO email-linking rules, or exfiltrating WebAuthn assertions via `/kem/v1/webauthn`). Where: S1, S5. Why: compromises A1 and A2 (`SECURITY.md`).
- W2 Cross-user or cross-space read/write, admin privilege escalation, or bypass of space-chain, writer-signature, rollback, or federated home-epoch fences. Where: S2, S3, S4. Why: breaks A4 (`SECURITY.md`).
- W3 Client-side XSS, CSP/Trusted-Types bypass, or open redirect in the web vault or WebAuthn connector exposing vault keys or tokens. Where: S1, S5. Why: compromises A1 (`SECURITY.md`).
- W4 Outbound SSRF reaching loopback, link-local/IMDS, or unapproved private networks via UnifiedPush, push relay, federation descriptors, or OIDC/report requests. Where: S4, S6. Why: breaches A5 host network boundary (assumed).
- W5 Arbitrary file write, path traversal, quota/length bypass, or unauthenticated archive tampering in attachments, Sends, backup restore, or vault import parsers. Where: S2, S5, S7. Why: compromises A3 and A5 (assumed).
- W6 Pre-auth or low-cost remote crash, memory exhaustion, or FD/connection starvation defeating listener, body, replay-set, or parser caps. Where: S1, S2, S4, S5, S7. Why: threatens A5 (`SECURITY.md`).
- W7 Container, Helm, proxy, or CI/release pipeline compromise enabling unsigned/tampered artifacts or privilege escalation. Where: S8. Why: compromises A6 (`SECURITY.md`).

## Not wanted
- N1 Findings requiring a modified client or a device the attacker already controls and has unlocked, including DevTools on the web vault origin reading a recently closed tab's storage.
  Reason: accepted risk / out of scope. Source: `SECURITY.md` ("What counts"), `docs/self-hosting.md` ("The web vault on a shared computer").
- N2 Missing HTTP hardening headers with no demonstrated effect, or automated scanner findings without a concrete demonstration.
  Reason: out of scope. Source: `SECURITY.md` ("What counts").
- N3 Third-party dependency flaws that do not affect Klavidor Server, or operator deployment misconfigurations (weak settings, exposed port, plain HTTP without a TLS proxy).
  Reason: handled elsewhere / operator responsibility. Source: `SECURITY.md` ("Report a vulnerability", "What counts"), `docs/self-hosting.md` ("Reverse proxies").
- N4 Per-replica multiplication of in-memory IP rate limits or cross-replica DPoP/login-state replay across multi-replica deployments without load-balancer affinity.
  Reason: accepted risk (tokens and states remain DPoP-bound and sealed under shared `server.key`; 2FA attempt limits are DB-backed). Source: `docs/self-hosting.md` ("Several replicas").
- N5 Offline password guessing by whoever has a quantum computer and starts a sign-in, or recorded an `opaque1` sign-in: both sign-in protocols keep a ristretto255 OPRF, as no post-quantum one is standardized. Moving to `opaque2` protects recordings made after the move only.
  Reason: accepted risk; a 256-bit Secret Key (`sk2`) leaves nothing to guess. Source: `docs/opaque2-pq-spec.md` (4.14).
- N6 Telling, by repeated probes after the sign-in keys were renewed, that an email has an `opaque1` account that hasn't signed in since; and a false server testing guesses at a device's first sign-in (one per part, at most 9 in the combined sign-in).
  Reason: accepted risk; the first ends when the account moves or the older sign-in is removed, the second is defeated by a Secret Key. A way to tell accounts apart by any other content, size or amount of work is wanted. Source: `docs/opaque2-pq-spec.md` (4.14).

## Validation
- V1 Every finding must name the principal (`P1`–`P8`), concrete request or input, handler/parser path, violated invariant or boundary, and observable security impact.
- V2 Denial-of-service findings must show an unauthenticated or low-privilege principal defeating explicit connection, body, parser, or replay-set limits without operator misconfiguration (assumed).
- V3 Run offline Rust verification with `CARGO_NET_OFFLINE=true cargo test --workspace`; untrusted-byte parser defects should include a minimal reproducer suitable for `crates/*/fuzz`.
- V4 Verify web vault CSP/Trusted Types and auth/admin flows against `web/e2e/` (`0-delivery.spec.ts`, `6-trusted-types.spec.ts`, `5-admin.spec.ts`, `a-passkey.spec.ts`) and proxy WebSockets via `deploy/proxy/test/run.sh`.

## Surfaces

### S1 Authentication, DPoP, SSO, WebAuthn & Sessions
- paths: `crates/kemlock-api-kem/src/dpop.rs`, `crates/kemlock-api-kem/src/extract.rs`, `crates/kemlock-api-kem/src/jws.rs`, `crates/kemlock-api-kem/src/ratelimit.rs`, `crates/kemlock-api-kem/src/replay.rs`, `crates/kemlock-api-kem/src/service.rs`, `crates/kemlock-api-kem/src/routes/auth.rs`, `crates/kemlock-api-kem/src/routes/sso.rs`, `crates/kemlock-api-kem/src/routes/passkeys.rs`, `crates/kemlock-api-kem/src/routes/two_step.rs`, `crates/kemlock-api-kem/src/routes/connector.rs`, `crates/kemlock-api-kem/src/routes/signup_verify.rs`, `crates/kemlock-api-kem/assets/**`, `crates/kemlock-app/src/authenticate.rs`, `crates/kemlock-app/src/prelogin.rs`, `crates/kemlock-app/src/sign_in.rs`, `crates/kemlock-app/src/account_move.rs`, `crates/kemlock-api-kem/src/routes/sign_in.rs`, `crates/kemlock-app/src/sealed.rs`, `crates/kemlock-app/src/profile/resilience.rs`, `crates/kemlock-app/src/sso/**`, `crates/kemlock-crypto/src/opaque.rs`, `crates/kemlock-crypto/src/opaque2.rs`, `crates/kemlock-identity/src/**`
- reached by: P1, P2, P5
- input: OPAQUE/OPAQUE2 messages, sealed login states and grants handed back, `Authorization: DPoP` tokens, `DPoP` JWS headers, 2FA/WebAuthn assertions, OIDC callbacks, ID/logout tokens, `/kem/v1/webauthn` fragment options and redirect targets, setup/invite tokens.
- invariants:
  - I1 Every DPoP proof verifies `typ: dpop+jwt`, ES256/EdDSA signature (rejecting private `d` keys and weak Ed25519 points), `htm`, normalized `htu` against `KEMLOCK_DOMAIN`, `iat` within 60 s, `ath` hash of access token, stateless HMAC `nonce`, and bounded per-source/per-account replay sets. Enforced: `crates/kemlock-api-kem/src/dpop.rs` `DpopVerifier::check`, `DpopVerifier::verify_from`, `DpopVerifier::record_for_account`.
  - I2 Access tokens require the exact protected header (`alg: HS512`, `typ: at+jwt`), a valid HMAC-SHA-512 tag compared in constant time, under a key only the server holds, non-expired `exp`, matching `cnf.jkt`, unchanged `security_stamp`, confirmed email (when `verify_email` is on), and live device record bound to the same `dpop_jkt`. Enforced: `crates/kemlock-api-kem/src/jws.rs` `JwsTokenSigner::verify`, `crates/kemlock-app/src/authenticate.rs` `Authenticate::execute`.
  - I3 First-admin setup registration requires a verified HTTPS (trusted proxy `X-Forwarded-Proto`) or non-forwarded loopback connection. Enforced: `crates/kemlock-api-kem/src/routes/auth.rs` `require_secure_for_setup`, `crates/kemlock-api-kem/src/extract.rs` `is_secure_connection`.
  - I4 SSO redirects are restricted to `kemlock://sso`, server paths, or explicitly allowlisted browser extension origins (`kemlock-browser` only); OIDC email trust and back-channel logout JWTs are verified against IdP JWKS/claims. Enforced: `crates/kemlock-app/src/sso/config.rs` `SsoConfig::redirect_allowed_for`, `crates/kemlock-app/src/sso/claims.rs` `email_trust`, `crates/kemlock-identity/src/logout.rs` `validate_logout_token`.
  - I5 `/kem/v1/webauthn` enforces strict CSP (`CONNECTOR_CSP`, no inline script, `require-trusted-types-for 'script'`), strips non-alphanumeric extension IDs, refuses `mode=get` assertions for `kemlock://sso`, and requires ECDH P-256 `rk` sealing for app callbacks. A request with `v=2` mixes the app's one-time secret `rs` into the key and is never answered under the P-256-only seal. Not covered: the browser may keep the address it first opened, `rs` included, in its history; an app or server from before `webauthn-seal-2` has P-256 alone. Enforced: `crates/kemlock-api-kem/src/routes/connector.rs` `CONNECTOR_CSP`, `render`, `crates/kemlock-api-kem/assets/webauthn.js`.
  - I30 Requests to an identity provider go to `https` addresses without user info, never through a proxy or a redirect, and only to public addresses unless `KEMLOCK_SSO_ALLOW_PRIVATE=true`; cloud metadata, link-local and unroutable addresses are refused even then. Enforced: `crates/kemlock-identity/src/oidc.rs` `SafeHttpClient`, `OidcClient::allowing_private`, `crates/kemlock-app/src/admin/sso_admin.rs` `issuer_ok`.
  - I31 A second-step challenge works once, and what single sign-on brings (email, groups) is applied only after the account's own second step. Enforced: `crates/kemlock-api-kem/src/state.rs` `used_challenges`, `crates/kemlock-app/src/session.rs` `start_sso_session`.
  - I39 Prelogin and every password start answer an unknown email, an `opaque1` and an `opaque2` account with the same members, sizes and amount of work; a part that isn't the account's gets a stand-in, never an error; one request is one counted guess. Enforced: `crates/kemlock-app/src/sign_in.rs` (`docs/opaque2-pq-spec.md` 4.3 to 4.5).
  - I40 The combined sign-in issues tokens or a second-step challenge only after a MAC under the password sign-in's session key named the DPoP key of the request, and proves the server's `sig2` identity key under the same session key. The older `/kem/v1/auth/opaque/finish` has neither. Enforced: `crates/kemlock-app/src/sign_in.rs` (`docs/opaque2-pq-spec.md` 4.6).
  - I41 An account moves to `opaque2`, or to a newer epoch, only with a grant from a password sign-in minutes before, for the same account, device key and record, and with a MAC under a key from that sign-in over the new record and wrap; the server stores them in one transaction after a trial sign-in, and never moves an account back. Enforced: `crates/kemlock-app/src/account_move.rs`, `crates/kemlock-store-sql/src/repo/account_move.rs` (`docs/opaque2-pq-spec.md` 4.10).
  - I37 What an app says it supports (`clientFeatures`) is the client's own claim: at most 16 short names, kept for its own device only, and replaced or cleared by every sign-in and refresh. It may hold back or allow an account's move to a newer way, and no sign-in, proof or permission is accepted or refused because of it. Enforced: `crates/kemlock-domain/src/device.rs` `Device::clean_features`, `Device::shared_features`.
  - I43 ML-DSA passkey answers, which the server checks itself, are refused unless type, challenge, origin, relying party id, user presence and verification, backup flags, counter, exact key and signature lengths and the end of the authenticator data all hold; CBOR is read with no indefinite lengths, tags or duplicate keys and with bounded depth and size; registration with ML-DSA is off until `OFFER_ML_DSA` is on. Enforced: `crates/kemlock-identity/src/webauthn_mldsa.rs` `register`, `sign_in`, `crates/kemlock-identity/src/webauthn.rs` `OFFER_ML_DSA`.
- sinks: Token issuance, session creation/revocation, account registration/linking, WebAuthn credential/PRF delivery.

### S2 Vault Items, Spaces, Signed Chains, Files & Sends
- paths: `crates/kemlock-api-kem/src/**`, `crates/kemlock-app/src/**`, `crates/kemlock-blob/src/**`, `crates/kemlock-store-sql/src/**`
- reached by: P1 (public `/kem/v1/send-access/*`), P2, P3
- input: Encrypted item payloads, `If-Match`/`If-None-Match` revisions, writer signatures, Space member/collection/policy updates, signed space-chain records (up to 32 MiB for key replacement), streamed `KMA1` file bytes, Send metadata/password proofs, `/kem/v1/live` WebSocket connections.
- invariants:
  - I6 Single and batch item writes require `Authed` DPoP session, explicit optimistic-concurrency preconditions (`If-Match` or `If-None-Match: *`), and valid writer signatures (`sig1`/`sig2`) before persistence. Enforced: `crates/kemlock-api-kem/src/routes/items.rs` `put_item`, `expected_revision`, `crates/kemlock-api-kem/src/routes/write_sig.rs` `verify_writes_blocking`.
  - I7 Space item and collection mutations authorize the caller's confirmed membership and collection edit/manage rights before modifying state. Enforced: `crates/kemlock-app/src/spaces/access.rs` `load_and_authorize`, `authorize_write`.
  - I8 Space-chain appends cap bodies at 8 MiB (32 MiB only when the authenticated caller has a marked collection key to replace) and enforce minimum transfer rate (`BODY_RATE`) and chunk timeout (`CHUNK_WAIT`). Enforced: `crates/kemlock-api-kem/src/routes/space_chain.rs` `read_chain_body`, `may_send_large`.
  - I9 Uploaded attachments and `KMA1` Send files stream chunk-by-chunk through exact `KMA1` magic/header/chunk-length verification without buffering the whole file in memory. Enforced: `crates/kemlock-blob/src/kma1.rs` `StreamCheck::push`, `StreamCheck::finish`, `crates/kemlock-blob/src/store.rs` `ObjectUpload`.
  - I10 Public Send access routes rate-limit password proofs per Send and per source IP, and enforce `max_access` limits across federated views. Enforced: `crates/kemlock-api-kem/src/routes/sends.rs` `handle_access`, `count_try`, `refuse_if_limited_elsewhere`.
- sinks: SQLite/PostgreSQL/MySQL item/space/Send writes, local/S3 blob storage writes and deletes, WebSocket live nudges.

### S3 Admin Console & Federation Admin API
- paths: `crates/kemlock-api-admin/src/**`, `crates/kemlock-api-fed/src/admin.rs`, `crates/kemlock-api-fed/src/admin/**`, `crates/kemlock-app/src/admin/**`
- reached by: P6 (plus `/admin/v1/openapi.json` and `/admin/v1/federation/openapi.json` public)
- input: Admin step-up OPAQUE/TOTP/passkey proofs, `Step-Up-Token` header, user/space/invitation/settings/SSO/compliance/push-relay mutations, federation pairing codes, peer addresses, offer acceptances, and promotion/rotation approvals.
- invariants:
  - I11 Every `/admin/v1/*` and `/admin/v1/federation/*` handler (except OpenAPI JSON) requires an authenticated account that is both an admin AND has a confirmed two-step method. Enforced: `crates/kemlock-api-admin/src/extract.rs` `Caller`, `crates/kemlock-app/src/authenticate.rs` `is_effective_admin`, `crates/kemlock-server/src/federation.rs` `ApiGate::authorize`.
  - I12 Every admin write and CSV export requires a fresh device-bound `Step-Up-Token`, with step-up TOTP/passkey attempts reserved in the database before verification to prevent parallel brute force. Enforced: `crates/kemlock-api-admin/src/extract.rs` `Writer`, `crates/kemlock-api-admin/src/routes.rs` `step_up_totp`, `step_up_passkey_finish`.
  - I13 Secret settings and security-report settings are audited by key name only, never logging secret values. Enforced: `crates/kemlock-api-admin/src/routes.rs` `audits_by_name_only`, `settings_put`.
- sinks: Account erasure/disable/2FA reset, global settings and SSO/OIDC mutations, federation peer pinning/unpairing/promotion, CSV audit exports.

### S4 Federation S2S Protocol, Pairing & Home Fence
- paths: `crates/kemlock-api-fed/src/routes.rs`, `crates/kemlock-api-fed/src/session.rs`, `crates/kemlock-api-fed/src/pair.rs`, `crates/kemlock-api-fed/src/homegate.rs`, `crates/kemlock-federation/src/**`, `crates/kemlock-server/src/federation.rs`
- reached by: P1 (public `/fed/v1/*`), P4, P6
- input: Deterministic CBOR descriptors, CPace pairing messages, WebSocket handshake hellos and sealed binary frames (up to 5 MiB), signed key/change/home/promotion records, peer-advertised base URLs, `/kem/v1/spaces/*` and `/admin/v1/spaces/*/owner` requests.
- invariants:
  - I14 Federation WebSocket sessions enforce a 10 s hello timeout, per-source failed-hello throttling, pinned `sig1` peer authentication (`accept_shared`) before KEM work, strict deterministic CBOR decoding, and 1,000 frames/min per peer. Enforced: `crates/kemlock-api-fed/src/session.rs` `serve_session_from`, `crates/kemlock-federation/src/session.rs` `Replica::accept_shared`, `crates/kemlock-federation/src/cbor.rs` `decode`.
  - I15 Replicated `kem1` change records verify origin and writer signatures, collection permissions, revision bounds, and anti-rollback lineage rules before applying. Enforced: `crates/kemlock-federation/src/writes.rs` `judge`.
  - I16 Outbound peer connections validate plain base URLs, enforce HTTPS and public-only DNS resolution for descriptor-supplied addresses (blocking private, loopback, link-local/IMDS, Teredo, NAT64/6to4 embedded IPv4), forbid unroutable/IMDS resolutions even for admin-named hosts, and dial resolved IPs directly without redirects. Enforced: `crates/kemlock-federation/src/addr.rs` `base_url`, `resolve`, `is_public_ip`, `is_never_dialled`.
  - I17 Home-only writes and reads on federated vaults, the signed-writes switch of an account or a space included, are fenced with `409` on replicas, which name the home server only to callers allowed to know it, using percent-decoded UUID path parsing, failing closed (`400`/`503`) on malformed IDs or store errors. Enforced: `crates/kemlock-api-fed/src/homegate.rs` `home_gate`, `home_only_target`, `HomeAuth`.
- sinks: Replicated vault/member/Send DB writes, peer key rotation/revocation state, outbound HTTP/WebSocket peer dials.

### S5 Embedded Web Vault SPA & WASM Crypto/Import
- paths: `crates/kemlock-server/src/web.rs`, `web/src/**`, `web/index.html`, `crates/kemlock-wasm/src/**`, `crates/kemlock-import/src/**`, `crates/kemlock-import-wasm/src/**`, `crates/kemlock-crypto/src/**`, `crates/kemlock-domain/src/**`
- reached by: P1, P2, P3, P6
- input: Browser URLs/query parameters (`next`), API JSON responses, user-imported CSV/JSON/ZIP/KDBX vault exports (parsed in WASM), encrypted vault blobs and cryptographic envelopes.
- invariants:
  - I18 Every embedded web vault response carries strict CSP (`default-src 'none'`, `script-src 'self' 'wasm-unsafe-eval'`, `frame-ancestors 'none'`, `require-trusted-types-for 'script'; trusted-types kemlock`), COOP/COEP/CORP isolation, and rejects `..`/`\` asset paths. Enforced: `crates/kemlock-server/src/web.rs` `CONTENT_SECURITY_POLICY`, `secure`, `file`.
  - I19 Browser script-URL creation uses the single `kemlock` Trusted Types policy restricting worker scripts to same-origin, and post-auth redirects accept same-origin paths only. Enforced: `web/src/lib/trusted-types.ts` `scriptUrl`, `web/src/lib/safe-next.ts` `safeNext`.
  - I20 Vault import parsers enforce strict upfront caps on raw input (32 MiB), ZIP size (128 MiB), inflated bytes (256 MiB), entry count (10,000), folder depth (8), and KDF cost (PBKDF2/Argon2/AES-KDF). Enforced: `crates/kemlock-import/src/limits.rs` `Limits::check_input`, `Limits::check_zip_input`.
- sinks: Browser DOM/Web Worker execution, IndexedDB/sessionStorage key handling, WASM memory/CPU, vault item creation.

### S6 Outbound Push, Mail & Security Reports
- paths: `crates/kemlock-notify/src/**`, `crates/kemlock-reports/src/**`, `crates/kemlock-api-kem/src/routes/push.rs`, `crates/kemlock-api-kem/src/routes/reports.rs`, `crates/kemlock-server/src/notify.rs`, `crates/kemlock-server/src/reports.rs`
- reached by: P2, P5, P6
- input: User-registered UnifiedPush endpoint URLs and APNs tokens, admin push-relay URL/SMTP settings, user-submitted emails for HIBP breach lookups.
- invariants:
  - I21 UnifiedPush endpoints must be `https` on port 443 or 8443; DNS is resolved before dialing, non-public IPs (and loopback/link-local/IMDS/Teredo/SIIT even when `KEMLOCK_UNIFIEDPUSH_ALLOW_PRIVATE=true`) are rejected, redirects/proxies are disabled, and connections pin to verified IPs. Enforced: `crates/kemlock-app/src/push.rs` `check_unifiedpush_endpoint`, `crates/kemlock-notify/src/push/unifiedpush.rs` `is_public_ip`, `is_lan_ip`, `send_one`.
  - I22 Optional push relay URLs require HTTPS (loopback exception only) and public-only DNS resolution before dialing directly without redirects; installation credentials are sealed under `server.key`. Enforced: `crates/kemlock-notify/src/push/mod.rs` `RelayClient::new`, `RelayClient::send_sync`, `open_installation`.
  - I23 HIBP breach lookups require authentication, daily per-user quota checks, and (when SMTP is configured) prior emailed proof of address ownership. Enforced: `crates/kemlock-api-kem/src/routes/reports.rs` `handle_breached_account`, `proven`, `spend_daily`.
- sinks: Outbound HTTP/2/TLS connections (UnifiedPush, APNs, push relay, HIBP), outbound SMTP mail.

### S7 Server Runtime, Config, Keys, Backups & CLI
- paths: `crates/kemlock-server/src/**`, `crates/kemlock-backup/src/**`, `crates/kemlock-cli/src/**`
- reached by: P1 (TCP listener), P7 (env/TOML/CLI/backup archives)
- input: Raw TCP/HTTP1/HTTP2 connections, `KEMLOCK_*` env vars, `kemlock.toml`, `server.key`, age-encrypted tar/zstd backup archives, CLI arguments.
- invariants:
  - I24 The TCP listener enforces first-request (10 s), keep-alive/idle (125 s), and write-progress (60 s) timeouts, HTTP/2 stream (100) and header (32 KiB) caps, per-IP (/48 for IPv6) and total connection limits capped to three quarters of the open-file limit. Enforced: `crates/kemlock-server/src/listener.rs` `fd_budget`, `serve`, `serve_connection`, `Tracker::admit`.
  - I25 Startup creates `/data` with mode `0700` and private key files (`server.key`, sealed setups) with `0600` (`create_new`), enforces strict proxy CIDR (no `/0`) and alphanumeric browser extension ID validation, and refuses to start a `fips` build if AWS-LC FIPS self-test fails. Enforced: `crates/kemlock-server/src/keys.rs` `create_data_folder`, `create_private`, `crates/kemlock-server/src/config.rs` `parse_proxies`, `parse_extension_ids`, `crates/kemlock-server/src/app.rs` `refuse_unless_fips`.
  - I26 Backup restores reject path traversal/non-regular entries, bound unpacked size (16 GiB/file, 50x archive size, 2M files), verify `manifest.mac` under `server.key` (unless `--allow-unauthenticated`), verify every file SHA-256, and refuse `server.key` or SQLite database files inside archives. Enforced: `crates/kemlock-backup/src/archive.rs` `read_archive_within`, `safe_relative`, `is_restorable_data_file`, `is_never_restored`, `verify_unpacked`, `crates/kemlock-backup/src/manifest.rs` `check_manifest_mac`.
  - I38 A new backup recipient, in the console or at first set-up, must be a Klavidor hybrid key (ML-KEM-1024 and X25519). An age (X25519) key already in use, saved or from the environment or `--recipient`, still works and is warned about. Enforced: `crates/kemlock-app/src/admin/settings.rs` `Settings::apply`, `crates/kemlock-app/src/setup_basics.rs` `ServerBasics::changes`, `crates/kemlock-server/src/backups.rs` `older_key_warning`.
- sinks: Process sockets/FDs, `/data` filesystem, SQLite/PostgreSQL/MySQL full restore, `server.key` and admin-role reset.

### S8 Container, Helm, Proxy Deployments & CI/Release Pipeline
- paths: `docker/**`, `deploy/helm/**`, `deploy/proxy/**`, `deploy/systemd/**`, `deploy/podman/**`, `deploy/proxmox/**`, `deploy/home-assistant/**`, `deploy/truenas/**`, `deploy/unraid/**`, `compose.yaml`, `.github/workflows/**`, `tools/repo-settings.sh`, `tools/third-party-notices.sh`
- reached by: P7 (plus untrusted PR authors triggering non-release CI workflows)
- input: Git refs/tags, Helm values, Docker build args, upstream toolchains/crates/npm packages, reverse-proxy forwarded headers.
- invariants:
  - I27 Release builds pin base images by SHA-256 digest, verify downloaded Zig/wasm-pack/binaryen tarballs by SHA-256, build with `cargo --locked` and `npm ci --ignore-scripts`, and ship static musl binaries as non-root (`65532`) on a minimal rootfs. Enforced: `docker/Dockerfile`.
  - I28 Helm deployments disable Kubernetes API token automounting (`automountServiceAccountToken: false`), fail template rendering if `ipHeader` is set without `trustedProxies`, and guard multi-replica settings via `kemlock.validate`. Enforced: `deploy/helm/kemlock-server/templates/deployment.yaml`, `deploy/helm/kemlock-server/templates/_helpers.tpl`.
  - I29 Release workflows pin GitHub Actions by commit SHA, disable `persist-credentials`, avoid build caches for release jobs, and refuse version tags not on the default branch. Enforced: `.github/workflows/release.yml` `plan`, `notices`.
- sinks: Published OCI images and release archives (cosign/SLSA), Kubernetes pod security context, host installation scripts.

### S9 Agent Access (off by default)
- paths: `crates/kemlock-api-kem/src/routes/agents.rs`, `crates/kemlock-app/src/agents/**`, `crates/kemlock-crypto/src/agent1/**`, `crates/kemlock-domain/src/agents.rs`, `crates/kemlock-notify/src/push/agent.rs`, `crates/kemlock-store-sql/src/repo/agents.rs`
- reached by: P1 (pairing routes), P2, P8
- input: Pairing messages, approver sets, capability manifests, sealed requests, releases, notices and controls, runner tokens and DPoP proofs.
- invariants:
  - I32 The routes answer `404` unless `KEMLOCK_AGENT_ACCESS_1` is on, work only on the account's home server, and let a runner in only while its account has agent access turned on. Enforced: `crates/kemlock-api-kem/src/routes/agents.rs` `agent_middleware`, `require_home_server`.
  - I33 Runner tokens are refused on every phone and account route, and account tokens on every runner route. Enforced: `crates/kemlock-api-kem/src/routes/agents.rs` `RunnerAuthed`, `PhoneAuthed`.
  - I34 A runner stops working when it is revoked, or when its account is disabled or waiting to be erased; an error of the store counts as a no. Enforced: `crates/kemlock-api-kem/src/routes/agents.rs` `RepoRunnerAuth`, `RunnerAuthed`, `runner_token_refresh`.
  - I35 Changes to the set of approving phones are hash-chained and signed by an active phone. Enforced: `crates/kemlock-crypto/src/agent1/approver.rs` `verify_initial_approver_set`, `verify_next_approver_set`.
  - I36 Requests, cancels, results and wake-ups are limited for each runner, bodies are bounded before they are read, and a cancel withdraws only the alert of that request. Enforced: `crates/kemlock-api-kem/src/routes/agents.rs` `AgentLimits`, `runner_cancel_request`, `crates/kemlock-notify/src/push/agent.rs` `AgentPushSender`.
- sinks: Runner pairing and token issuance, stored sealed frames, high-priority push alerts, WebSocket nudges.

## Global invariants
- G1 Memory safety across the Rust workspace: `unsafe` code is forbidden at the workspace lint level. Enforced: `Cargo.toml` `[workspace.lints.rust]` `unsafe_code = "forbid"`.
- G2 Outermost security headers on every HTTP response (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cache-Control: no-store` on `/kem/v1/` and `/admin/v1/`, and HSTS when `KEMLOCK_DOMAIN` is `https://`). Enforced: `crates/kemlock-server/src/security_headers.rs` `add_security_headers`.
- G3 Trusted-proxy-only client IP resolution: forwarded IP headers are read only when the TCP peer matches `KEMLOCK_TRUSTED_PROXIES`, taking the right-most untrusted address across all header lines. Enforced: `crates/kemlock-server/src/client_addr.rs` `settle_client_address`, `crates/kemlock-api-kem/src/ratelimit.rs` `client_ip`.
- G4 Query strings are omitted from HTTP tracing spans so query tokens (`?token=`, `?t=`) are never logged. Enforced: `crates/kemlock-server/src/app.rs` `PathOnlySpan::make_span`.
- G5 Database-stored second-step and server secrets are bound-sealed to their owning accounts/purposes under `server.key`, and legacy bare blobs are disabled once migration completes; SQLite enables `secure_delete`. Enforced: `crates/kemlock-store-sql/src/bind_secrets.rs` `SqlStore::bind_secrets`, `crates/kemlock-app/src/sealed.rs` `allow_bare_secrets`, `crates/kemlock-store-sql/src/connect.rs` `secure_delete`.
- G6 JSON request bodies are bounded (2 MiB default, 6 MiB batch) and HTTP requests time out after 30 s (5 min for space-chain POSTs). Enforced: `crates/kemlock-api-kem/src/extract.rs` `Body`, `BatchBody`, `crates/kemlock-server/src/app.rs` `REQUEST_TIMEOUT`, `chain_timeout`.
- G7 Connections the server opens (identity provider, database, push, mail, report lists, object storage, federation) offer the post-quantum hybrid X25519MLKEM768 first and fall back to an older group where the other side lacks it. TLS toward clients ends at the operator's reverse proxy, which decides what they negotiate. Enforced: `crates/kemlock-identity/src/lib.rs` `install_crypto_provider`, `Cargo.toml` (`sqlx` `tls-rustls-aws-lc-rs`, no ring-based TLS feature).
