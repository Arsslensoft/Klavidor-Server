//! Request extractors: the capped body, the client address, a DPoP proof on a token endpoint,
//! and an authenticated actor. All reject with problem+json.

use crate::dpop::{DpopError, Pending};
use crate::problem::{Problem, rate_limited};
use crate::ratelimit::{Proxy, client_ip, ip_key, ip_key_48, joined_header};
use crate::state::{Api, Crypto, Store};
use axum::body::{Body as HttpBody, Bytes};
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, StatusCode, header};
use kemlock_app::ports::TokenSigner;
use kemlock_app::{Actor, AppError};
use kemlock_domain::UserId;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

/// JSON bodies are capped at 2 MiB (design, "Limits").
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Batch item writes, signed manifests, and key-replacement payloads may carry up to 500 `sig2`
/// signatures (~6.3 KiB base64url each) or a 2 MiB base64url manifest plus signature, so they
/// allow up to 6 MiB.
pub const MAX_BATCH_BODY_BYTES: usize = 6 * 1024 * 1024;

/// The `DPoP-Nonce` header.
pub const DPOP_NONCE: HeaderName = HeaderName::from_static("dpop-nonce");

/// The raw request body, read up to [`MAX_BODY_BYTES`]. Must be a handler's last argument.
#[derive(Debug)]
pub struct Body(pub Bytes);

impl Body {
    /// Whether the request had no body at all.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Parses the body as JSON, with problem+json errors.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, Problem> {
        refuse_prf_results(&self.0)?;
        serde_json::from_slice(&self.0)
            .map_err(|e| Problem::bad_request(format!("the body isn't the JSON expected: {e}")))
    }
}

/// Refuses a body that carries a passkey's PRF output (`clientExtensionResults.prf.results`, or
/// the same under `extensions`), wherever it is: the output opens the vault and has no business
/// leaving the device. Checked here, before any route reads, keeps or logs the body.
fn refuse_prf_results(body: &[u8]) -> Result<(), Problem> {
    // The cheap look first: hardly any body has such a member.
    if !body.windows(7).any(|window| window == b"results") {
        return Ok(());
    }
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        // Not JSON: the caller's own parse says so.
        return Ok(());
    };
    if holds_prf_results(&value) {
        return Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "prf-results-sent",
            "The passkey's secret output must stay on the device",
        )
        .detail("send only prf.enabled of the passkey's extension results"));
    }
    Ok(())
}

fn holds_prf_results(value: &Value) -> bool {
    match value {
        Value::Object(members) => members.iter().any(|(name, member)| {
            let extensions = name.eq_ignore_ascii_case("clientExtensionResults")
                || name.eq_ignore_ascii_case("extensions");
            (extensions
                && member
                    .get("prf")
                    .is_some_and(|p| p.get("results").is_some()))
                || holds_prf_results(member)
        }),
        Value::Array(items) => items.iter().any(holds_prf_results),
        _ => false,
    }
}

impl<S: Send + Sync> FromRequest<S> for Body {
    type Rejection = Problem;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Problem> {
        let body: HttpBody = req.into_body();
        axum::body::to_bytes(body, MAX_BODY_BYTES)
            .await
            .map(Body)
            .map_err(|_| Problem::payload_too_large())
    }
}

/// How many batch bodies the server holds at once, and how many one account may.
const BATCH_PLACES: usize = 8;
const BATCH_PLACES_AN_ACCOUNT: usize = 2;
/// How long a batch waits for a place before it is asked to try again.
const BATCH_WAIT: Duration = Duration::from_millis(200);

static SERVER_BATCHES: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(BATCH_PLACES)));
static ACCOUNT_BATCHES: LazyLock<std::sync::Mutex<HashMap<UserId, Weak<Semaphore>>>> =
    LazyLock::new(Default::default);

/// Places held for one batch body, released when the answer is done.
#[derive(Debug)]
struct BatchPlace {
    _server: OwnedSemaphorePermit,
    _account: Option<OwnedSemaphorePermit>,
}

/// Request body extractor capped at [`MAX_BATCH_BODY_BYTES`] for batch writes and manifests.
/// Places are taken before the body is read, and held until the answer.
#[derive(Debug)]
pub struct BatchBody {
    body: Body,
    _place: BatchPlace,
}

impl std::ops::Deref for BatchBody {
    type Target = Body;

    fn deref(&self) -> &Body {
        &self.body
    }
}

impl BatchBody {
    /// Parses the body as JSON, with problem+json errors.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, Problem> {
        self.body.json()
    }
}

async fn take_place(slots: Arc<Semaphore>) -> Result<OwnedSemaphorePermit, Problem> {
    match tokio::time::timeout(BATCH_WAIT, slots.acquire_owned()).await {
        Ok(Ok(place)) => Ok(place),
        _ => Err(rate_limited(1)),
    }
}

fn account_batches(account: UserId) -> Arc<Semaphore> {
    let mut held = ACCOUNT_BATCHES
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(slots) = held.get(&account).and_then(Weak::upgrade) {
        slots
    } else {
        held.retain(|_, slots| slots.strong_count() > 0);
        let slots = Arc::new(Semaphore::new(BATCH_PLACES_AN_ACCOUNT));
        held.insert(account, Arc::downgrade(&slots));
        slots
    }
}

async fn take_batch_place(account: Option<UserId>) -> Result<BatchPlace, Problem> {
    let server = take_place(SERVER_BATCHES.clone()).await?;
    let account = match account {
        Some(account) => Some(take_place(account_batches(account)).await?),
        None => None,
    };
    Ok(BatchPlace {
        _server: server,
        _account: account,
    })
}

impl<S: Send + Sync> FromRequest<S> for BatchBody {
    type Rejection = Problem;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Problem> {
        let account = req.extensions().get::<UserId>().copied();
        let place = take_batch_place(account).await?;
        let body: HttpBody = req.into_body();
        let bytes = axum::body::to_bytes(body, MAX_BATCH_BODY_BYTES)
            .await
            .map_err(|_| Problem::payload_too_large())?;
        Ok(BatchBody {
            body: Body(bytes),
            _place: place,
        })
    }
}

/// The address of the peer that opened the connection, never a forwarded one.
fn peer_address(parts: &Parts) -> IpAddr {
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

pub(crate) fn peer_and_header<S: Store, P: Crypto, K: TokenSigner + Clone + 'static>(
    parts: &Parts,
    api: &Api<S, P, K>,
) -> IpAddr {
    let peer = peer_address(parts);
    // Every line of the header, not the first: a proxy may append its own line after the client's.
    let header = api
        .config
        .ip_header
        .as_deref()
        .and_then(|name| joined_header(&parts.headers, name));
    client_ip(peer, header.as_deref(), &api.config.trusted_proxies)
}

/// Headers that say a proxy forwarded the request.
const FORWARDING_HEADERS: [&str; 5] = [
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-real-ip",
];

/// Whether the connection a request came over is a secure context (HTTPS, or a browser on this
/// machine), decided from the connection and never from what the client says about itself:
///
/// - a peer that is a trusted proxy (`KEMLOCK_TRUSTED_PROXIES`) says which scheme the client used
///   in `X-Forwarded-Proto`, and `https` there makes the request secure;
/// - any other peer is secure only if it is on this machine (loopback) and the request carries no
///   forwarding header, because a proxy on this machine that was not named as one would make
///   every remote client look local;
/// - TLS terminated by this server will count too, when it exists.
///
/// The `Origin` header is the browser's claim about its page, which any client can write, so it
/// decides nothing; nor does the configured `KEMLOCK_DOMAIN`, which says what clients are meant to use,
/// not what this connection is.
pub fn is_secure_connection(
    peer: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &[Proxy],
    ip_header: Option<&str>,
) -> bool {
    let peer = peer.to_canonical();
    if trusted_proxies.iter().any(|proxy| proxy.contains(peer)) {
        // The nearest proxy appends last, so the last value is the one a trusted proxy wrote.
        return headers
            .get_all("x-forwarded-proto")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .is_some_and(|scheme| scheme.trim().eq_ignore_ascii_case("https"));
    }
    let forwarded = FORWARDING_HEADERS
        .iter()
        .copied()
        .chain(ip_header)
        .any(|name| headers.contains_key(name));
    peer.is_loopback() && !forwarded
}

/// Whether the request came over a secure connection; see [`is_secure_connection`].
#[derive(Clone, Copy, Debug)]
pub struct SecureConnection(pub bool);

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> FromRequestParts<Api<S, P, K>>
    for SecureConnection
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, api: &Api<S, P, K>) -> Result<Self, Problem> {
        Ok(SecureConnection(is_secure_connection(
            peer_address(parts),
            &parts.headers,
            &api.config.trusted_proxies,
            api.config.ip_header.as_deref(),
        )))
    }
}

/// The client's address, behind a trusted proxy if there is one.
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub IpAddr);

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> FromRequestParts<Api<S, P, K>>
    for ClientIp
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, api: &Api<S, P, K>) -> Result<Self, Problem> {
        Ok(ClientIp(peer_and_header(parts, api)))
    }
}

pub(crate) fn dpop_problem<S: Store, P: Crypto, K: TokenSigner + Clone + 'static>(
    api: &Api<S, P, K>,
    error: DpopError,
) -> Problem {
    match error {
        DpopError::Invalid(reason) => Problem::new(
            StatusCode::UNAUTHORIZED,
            "invalid-dpop-proof",
            "The DPoP proof is invalid",
        )
        .detail(reason)
        .header(
            header::WWW_AUTHENTICATE,
            r#"DPoP error="invalid_dpop_proof", algs="ES256 EdDSA""#,
        ),
        DpopError::UseNonce => Problem::new(
            StatusCode::UNAUTHORIZED,
            "use-dpop-nonce",
            "The DPoP proof must carry the server's nonce",
        )
        .with("error", json!("use_dpop_nonce"))
        .header(header::WWW_AUTHENTICATE, r#"DPoP error="use_dpop_nonce""#)
        .header(DPOP_NONCE, &api.dpop.current_nonce(api.now())),
        DpopError::Overloaded => Problem::overloaded(),
    }
}

/// The proof header's text: there must be exactly one.
pub(crate) fn proof_header<'a, S: Store, P: Crypto, K: TokenSigner + Clone + 'static>(
    parts: &'a Parts,
    api: &Api<S, P, K>,
) -> Result<&'a str, Problem> {
    let mut values = parts.headers.get_all("dpop").iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(dpop_problem(
            api,
            DpopError::Invalid("exactly one DPoP header is required"),
        ));
    };
    value
        .to_str()
        .map_err(|_| dpop_problem(api, DpopError::Invalid("the DPoP header isn't text")))
}

/// Checks the request's proof and remembers it. `source` names the client address of a request
/// nobody is authenticated for: its proofs may take only their share of the open set.
fn verify_proof<S: Store, P: Crypto, K: TokenSigner + Clone + 'static>(
    parts: &Parts,
    api: &Api<S, P, K>,
    access_token: Option<&str>,
    source: Option<&str>,
) -> Result<String, Problem> {
    let proof = proof_header(parts, api)?;
    api.dpop
        .verify_from(
            source.map(str::as_bytes),
            proof,
            parts.method.as_str(),
            parts.uri.path(),
            api.now(),
            access_token,
        )
        .map_err(|e| dpop_problem(api, e))
}

/// A request to a token endpoint: its DPoP proof checked, with the thumbprint of the proof's key.
///
/// Nobody is authenticated yet, so checking proofs is limited per client address first: a proof
/// costs a signature check and, when it passes, room in the replay set.
#[derive(Clone, Debug)]
pub struct Proof {
    pub jkt: String,
    pub ip: IpAddr,
}

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> FromRequestParts<Api<S, P, K>>
    for Proof
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, api: &Api<S, P, K>) -> Result<Self, Problem> {
        let ip = peer_and_header(parts, api);
        api.limits
            .proof
            .check(&ip_key(ip), api.now())
            .map_err(rate_limited)?;
        // The open set's share is per /48, not per /56: a free /48 holds 256 of the /56s.
        let jkt = verify_proof(parts, api, None, Some(&ip_key_48(ip)))?;
        Ok(Proof { jkt, ip })
    }
}

/// A request to the refresh endpoint: its DPoP proof checked but not remembered yet, with the
/// thumbprint of the proof's key.
///
/// A refresh proof carries no access token, so remembering it on arrival would put it in the
/// open set anyone can fill, and a full set would stop every device refreshing. The handler
/// instead records it (in the set of proofs that belong to sessions) once the refresh token is
/// found and bound to this key. Limited per client address like [`Proof`].
#[derive(Clone, Debug)]
pub struct RefreshProof {
    pub jkt: String,
    pub ip: IpAddr,
    pub pending: Pending,
}

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> FromRequestParts<Api<S, P, K>>
    for RefreshProof
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, api: &Api<S, P, K>) -> Result<Self, Problem> {
        let ip = peer_and_header(parts, api);
        api.limits
            .proof
            .check(&ip_key(ip), api.now())
            .map_err(rate_limited)?;
        let proof = proof_header(parts, api)?;
        let pending = api
            .dpop
            .verify_unrecorded(proof, parts.method.as_str(), parts.uri.path(), api.now())
            .map_err(|e| dpop_problem(api, e))?;
        Ok(RefreshProof {
            jkt: pending.jkt.clone(),
            ip,
            pending,
        })
    }
}

/// An authenticated request: `Authorization: DPoP <token>` and a proof made with the key the
/// token is bound to, for an account whose security stamp still matches.
#[derive(Clone, Debug)]
pub struct Authed {
    pub actor: Actor,
    pub jkt: String,
    pub ip: IpAddr,
    /// When the access token expires, in Unix seconds: a connection that outlives the request
    /// (a WebSocket) ends then.
    pub expires_at: i64,
    /// When the sign-in the session began with happened, in Unix seconds. A refresh keeps it, so
    /// it is the age of the last real sign-in, not of the token.
    pub auth_time: i64,
    /// The refresh-token family of the session, when the access token names it.
    pub family: Option<Uuid>,
    /// The security stamp the access token carries, for the same connections to check.
    pub security_stamp: Uuid,
    /// The account's key version, read with the stamp the token was checked against: what a wrap
    /// of the root key in this request is for, when the client doesn't say.
    pub key_version: u32,
    /// Whether the client named `proof-refused` in [`ANSWERS_HEADER`], so a refused proof is
    /// answered with it.
    pub reads_proof_refused: bool,
}

/// Where a client lists, comma separated, the answers it reads that released apps and extensions
/// don't know. Without one it gets the answer it knows.
pub const ANSWERS_HEADER: &str = "x-kemlock-answers";

fn names_answer(headers: &HeaderMap, answer: &str) -> bool {
    headers
        .get_all(ANSWERS_HEADER)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|name| name.trim() == answer)
}

/// Marks a 401 as a refused token (RFC 9449, section 7.1); other problems pass unchanged.
pub(crate) fn invalid_token(problem: Problem) -> Problem {
    if problem.status == StatusCode::UNAUTHORIZED {
        problem.header(header::WWW_AUTHENTICATE, r#"DPoP error="invalid_token""#)
    } else {
        problem
    }
}

pub(crate) fn dpop_challenge(detail: &'static str) -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "Authentication is required",
    )
    .detail(detail)
    .header(header::WWW_AUTHENTICATE, r#"DPoP algs="ES256 EdDSA""#)
}

/// Extracts `<token>` from `Authorization: DPoP <token>`, if present and non-empty.
pub(crate) fn dpop_auth_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("dpop"))
        .map(|(_, token)| token.trim())
        .filter(|token| !token.is_empty())
}

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> FromRequestParts<Api<S, P, K>>
    for Authed
{
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, api: &Api<S, P, K>) -> Result<Self, Problem> {
        if let Some(authed) = parts.extensions.get::<Authed>().cloned() {
            parts.extensions.insert(authed.actor.user);
            return Ok(authed);
        }
        let token = dpop_auth_token(&parts.headers)
            .ok_or_else(|| dpop_challenge("send Authorization: DPoP <access token>"))?;
        // The token itself first (signature and expiry, no state): a request with a made-up or
        // expired token must not get as far as taking room in the proof replay set.
        let Ok(claims) = api.signer.verify(token, api.crypto.now()) else {
            return Err(invalid_token(Problem::from(AppError::Unauthorized)));
        };
        // A token anyone who registered holds is enough to get a proof into the set of
        // authenticated ones, so each device may make only so many a minute, and all of an
        // account's devices together only so many, so many devices don't multiply it. The
        // limits are only looked at here: a try is counted below, once the session behind the
        // token is found good, so a leaked or revoked token replayed without its key (or at
        // all) can't use up the owner's share. They are flat, a refusal for the rest of the
        // window with no growing wait, so an honest burst never becomes a lock-out.
        let device_key = format!("device:{}", claims.device.0);
        let account_key = format!("account:{}", claims.user);
        api.limits
            .device_proof
            .flat_blocked(&device_key, api.now())
            .map_err(rate_limited)?;
        api.limits
            .account_proof
            .flat_blocked(&account_key, api.now())
            .map_err(rate_limited)?;
        // The proof is checked now but remembered only once the session behind the token is
        // found good, in the account's own share of the set: a token that is signed but refused
        // takes no room, and no number of devices lets one account fill the set for everybody.
        let proof = proof_header(parts, api)?;
        let pending = api
            .dpop
            .verify_unrecorded_with(
                proof,
                parts.method.as_str(),
                parts.uri.path(),
                api.now(),
                Some(token),
            )
            .map_err(|e| dpop_problem(api, e))?;
        let jkt = pending.jkt.clone();
        let (actor, key_version) = api
            .authenticate()
            .execute_with_key_version(token, &jkt)
            .await
            .map_err(|e| invalid_token(Problem::from(e)))?;
        api.limits
            .device_proof
            .flat(&device_key, api.now())
            .map_err(rate_limited)?;
        // A refusal by the account's limit is not a try of this device: it is given back.
        if let Err(wait) = api.limits.account_proof.flat(&account_key, api.now()) {
            api.limits.device_proof.refund(&device_key, api.now());
            return Err(rate_limited(wait));
        }
        api.dpop
            .record_for_account(
                &pending,
                format!("user:{}", claims.user).as_bytes(),
                api.now(),
            )
            .map_err(|e| dpop_problem(api, e))?;
        // The device was used; the device list shows when.
        api.note_use(actor.device).await;
        parts.extensions.insert(actor.user);
        Ok(Authed {
            actor,
            jkt,
            ip: peer_and_header(parts, api),
            expires_at: claims.expires_at.unix_timestamp(),
            auth_time: claims.auth_time.unix_timestamp(),
            family: claims.family,
            security_stamp: claims.security_stamp,
            key_version,
            reads_proof_refused: names_answer(&parts.headers, "proof-refused"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).expect("a header name"),
                value.parse().expect("a header value"),
            );
        }
        map
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    #[test]
    fn a_body_that_carries_a_prf_output_is_refused() {
        for body in [
            r#"{"credential":{"clientExtensionResults":{"prf":{"results":{"first":"AA"}}}}}"#,
            r#"{"proof":{"webauthn":{"extensions":{"prf":{"enabled":true,"results":{}}}}}}"#,
            r#"{"list":[{"ClientExtensionResults":{"prf":{"results":null}}}]}"#,
        ] {
            let refused = refuse_prf_results(body.as_bytes()).expect_err(body);
            assert_eq!(refused.slug, "prf-results-sent", "{body}");
        }
        for body in [
            r#"{"credential":{"clientExtensionResults":{"prf":{"enabled":true}}}}"#,
            r#"{"results":[1,2],"prf":{"results":1}}"#,
            r#"not json: results"#,
        ] {
            assert!(refuse_prf_results(body.as_bytes()).is_ok(), "{body}");
        }
    }

    #[test]
    fn a_peer_on_this_machine_is_secure_without_forwarding_headers() {
        for peer in ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1"] {
            assert!(
                is_secure_connection(ip(peer), &headers(&[]), &[], None),
                "{peer}"
            );
        }
    }

    #[test]
    fn a_remote_peer_is_never_secure_whatever_it_claims() {
        let claims = headers(&[
            ("origin", "http://localhost:8080"),
            ("host", "localhost"),
            ("x-forwarded-proto", "https"),
        ]);
        for peer in ["203.0.113.5", "10.0.0.7", "2001:db8::1"] {
            assert!(
                !is_secure_connection(ip(peer), &claims, &[], None),
                "{peer}"
            );
        }
    }

    #[test]
    fn a_loopback_peer_behind_an_unlisted_proxy_is_not_local() {
        // nginx on the same host, not named in KEMLOCK_TRUSTED_PROXIES: its clients are remote.
        for name in FORWARDING_HEADERS {
            let forwarded = headers(&[(name, "198.51.100.9")]);
            assert!(
                !is_secure_connection(ip("127.0.0.1"), &forwarded, &[], None),
                "{name}"
            );
        }
        assert!(!is_secure_connection(
            ip("127.0.0.1"),
            &headers(&[("cf-connecting-ip", "198.51.100.9")]),
            &[],
            Some("cf-connecting-ip")
        ));
    }

    #[test]
    fn a_trusted_proxy_says_which_scheme_the_client_used() {
        let proxy = ip("10.0.0.1");
        let trusted = [Proxy::from(proxy)];
        let check =
            |pairs: &[(&str, &str)]| is_secure_connection(proxy, &headers(pairs), &trusted, None);
        assert!(check(&[("x-forwarded-proto", "https")]));
        assert!(check(&[("x-forwarded-proto", "HTTPS")]));
        assert!(!check(&[("x-forwarded-proto", "http")]));
        assert!(!check(&[]), "no header, no evidence");
        // The last value is the nearest proxy's; a client's own earlier value doesn't count.
        assert!(!check(&[("x-forwarded-proto", "https, http")]));
        assert!(check(&[("x-forwarded-proto", "http, https")]));
        assert!(!check(&[
            ("x-forwarded-proto", "https"),
            ("x-forwarded-proto", "http")
        ]));
        // A trusted proxy on this machine is judged by its header too, not by being local.
        assert!(!is_secure_connection(
            ip("127.0.0.1"),
            &headers(&[("x-forwarded-proto", "http")]),
            &[Proxy::from(ip("127.0.0.1"))],
            None
        ));
        // And an IPv4 proxy matches its mapped form.
        assert!(is_secure_connection(
            ip("::ffff:10.0.0.1"),
            &headers(&[("x-forwarded-proto", "https")]),
            &trusted,
            None
        ));
    }

    #[test]
    fn only_a_trusted_proxy_is_believed() {
        let trusted = [Proxy::from(ip("10.0.0.1"))];
        let https = headers(&[("x-forwarded-proto", "https")]);
        assert!(!is_secure_connection(
            ip("10.0.0.2"),
            &https,
            &trusted,
            None
        ));
    }

    #[tokio::test]
    async fn an_account_holds_two_batch_bodies_at_once() {
        let account = UserId::random();
        let first = take_batch_place(Some(account)).await.expect("first");
        let second = take_batch_place(Some(account)).await.expect("second");
        let third = take_batch_place(Some(account)).await;
        assert!(third.is_err());
        drop(first);
        let again = take_batch_place(Some(account))
            .await
            .expect("after one ends");
        drop(second);
        drop(again);
    }
}
