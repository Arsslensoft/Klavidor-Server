//! The OpenID Connect relying party: discovery, the authorization code flow with PKCE and a
//! nonce, ID token validation and back-channel logout tokens, over the `openidconnect` crate.
//!
//! [`OidcClient`] implements `kemlock_app::sso::OidcProvider`. It discovers a provider the first
//! time it is asked, keeps the provider's metadata and keys for [`DEFAULT_CACHE_TTL`], and fetches
//! them again when a signature fails to verify, which is what a key rotation looks like.
//!
//! The `openidconnect` crate verifies each ID token: its signature against the provider's keys,
//! the issuer, the audience, the expiry and the nonce. Claims it doesn't model (`amr`, `groups`,
//! `sid`) are read from the payload of the same, already verified, token.

use crate::logout::{self, SignatureError};
use crate::token::{decode_object, identity_claims, split};
use kemlock_app::sso::model::{AuthorizationRequest, CodeExchange, takes_prompt_login};
use kemlock_app::sso::{ClientConfig, IdentityClaims, LogoutClaims, OidcProvider, SsoError};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreIdToken, CoreProviderMetadata,
};
use openidconnect::{
    AsyncHttpClient, AuthorizationCode, ClaimsVerificationError, ClientId, ClientSecret, CsrfToken,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpRequest, HttpResponse, IssuerUrl, Nonce,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use url::{Host, Url};

/// How long a provider's metadata and keys are reused before they are fetched again.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(10 * 60);

/// The least time between two fetches of a provider's keys forced by a back-channel logout token
/// that doesn't verify. The route is open to anyone, so a forged token must not make the server
/// run discovery every time; a real key rotation is picked up by the first token after it, and by
/// the cache's own expiry otherwise.
pub const DEFAULT_REFRESH_FLOOR: Duration = Duration::from_secs(60);

/// How long a request to the provider may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// The largest answer read from a provider: discovery documents, key sets and token answers are
/// a few kilobytes.
const MAX_RESPONSE: usize = 1024 * 1024;

/// How long a failed discovery is answered from memory, so that a provider that is down is asked
/// once in a while and not by every request.
const FAILURE_MEMORY: Duration = Duration::from_secs(15);

/// How long a DNS lookup for an OIDC endpoint may take.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// What a refusal says when `KEMLOCK_SSO_ALLOW_PRIVATE` is all that would have allowed it.
const PRIVATE_HINT: &str =
    "set KEMLOCK_SSO_ALLOW_PRIVATE=true for a provider on a private or local network";

/// Whether `ip` is in AWS EC2's IPv6 instance metadata prefix (`fd00:ec2::/32`).
fn is_aws_imds_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0xfd00 && s[1] == 0x0ec2
}

/// Whether `ip` is in Teredo (`2001:0000::/32`), deprecated SIIT IPv4-translated
/// (`::ffff:0:0:0/96`), or RFC 8215 local-use NAT64 (`64:ff9b:1::/48`, where the embedded IPv4
/// position varies by local prefix length), which are never dialled.
fn is_unroutable_transition_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] == 0x2001 && s[1] == 0)
        || s[..6] == [0, 0, 0, 0, 0xffff, 0]
        || s[..3] == [0x64, 0xff9b, 1]
}

/// Extracts an embedded IPv4 address carried inside an IPv6 transition prefix:
/// IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`, excluding `::1`),
/// well-known NAT64 (`64:ff9b::/96`), and 6to4 (`2002::/16`).
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = ip.segments();
    let tail = Ipv4Addr::new(
        (s[6] >> 8) as u8,
        (s[6] & 0xff) as u8,
        (s[7] >> 8) as u8,
        (s[7] & 0xff) as u8,
    );
    if (!ip.is_loopback() && s[..6] == [0; 6]) || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return Some(tail);
    }
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        ));
    }
    None
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        // 0.0.0.0/8 ("this network").
        || a == 0
        // 100.64.0.0/10, shared address space (carrier-grade NAT).
        || (a == 100 && (64..=127).contains(&b))
        // 192.0.0.0/24, IETF protocol assignments.
        || (a == 192 && b == 0 && c == 0)
        // 192.88.99.0/24, retired 6to4 relay anycast.
        || (a == 192 && b == 88 && c == 99)
        // 198.18.0.0/15, benchmarking.
        || (a == 198 && (b == 18 || b == 19))
        // 240.0.0.0/4, reserved.
        || a >= 240)
}

fn public_v6(ip: Ipv6Addr) -> bool {
    if is_unroutable_transition_v6(ip) || is_aws_imds_v6(ip) {
        return false;
    }
    if let Some(v4) = embedded_v4(ip) {
        return public_v4(v4);
    }
    let s = ip.segments();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        // fc00::/7, unique local.
        || (s[0] & 0xfe00) == 0xfc00
        // fe80::/10 link-local and fec0::/10 site-local.
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        // 2001:db8::/32, documentation.
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        // 100::/64, discard-only.
        || s[..4] == [0x100, 0, 0, 0]
        // 2001:2::/48, benchmarking.
        || (s[0] == 0x2001 && s[1] == 2 && s[2] == 0)
        // 2001:10::/28, ORCHID (never routed).
        || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x10))
}

/// Whether `ip` is on the public internet.
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

/// Alibaba Cloud's instance metadata, inside 100.64.0.0/10.
const ALIBABA_METADATA: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

/// RFC 1918, loopback, or 100.64.0.0/10 (carrier-grade NAT, which Tailscale uses).
fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private() || ip.is_loopback() || (a == 100 && (64..=127).contains(&b))
}

/// Addresses that an OIDC client must NEVER dial even when `KEMLOCK_SSO_ALLOW_PRIVATE` is on:
/// cloud metadata & link-local (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::/32`), `0.0.0.0/8`,
/// unspecified, broadcast, multicast, site-local, Teredo, deprecated SIIT, Alibaba Cloud's
/// metadata address, and IPv6-mapped / compatible / NAT64 / 6to4 forms of any of those.
pub(crate) fn is_never_dialled(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4 == ALIBABA_METADATA
        }
        IpAddr::V6(v6) => {
            if is_aws_imds_v6(v6) || is_unroutable_transition_v6(v6) {
                return true;
            }
            if let Some(v4) = embedded_v4(v6) {
                return is_never_dialled(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
        }
    }
}

/// Private / loopback addresses permitted ONLY when `allow_private` is enabled.
/// Excludes `fd00:ec2::/32` (AWS IPv6 IMDS), link-local, `0.0.0.0/8`, Teredo, SIIT, and 6to4.
fn is_allowed_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if is_aws_imds_v6(v6) || is_unroutable_transition_v6(v6) {
                return false;
            }
            if v6.is_loopback() {
                return true;
            }
            // Permit IPv4-mapped / NAT64 forms of RFC 1918 or loopback, but not 6to4.
            if v6.segments()[0] == 0x2002 {
                return false;
            }
            if let Some(v4) = embedded_v4(v6) {
                return is_private_v4(v4);
            }
            // fc00::/7 unique local (excluding fd00:ec2::/32 above).
            (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Whether `ip` may be dialled by the OIDC client under `allow_private`.
pub(crate) fn is_allowed_ip(ip: IpAddr, allow_private: bool) -> bool {
    if is_never_dialled(ip) {
        return false;
    }
    is_public_ip(ip) || (allow_private && is_allowed_private_ip(ip))
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(v4) => *v4 == Ipv4Addr::LOCALHOST,
        Host::Ipv6(v6) => *v6 == Ipv6Addr::LOCALHOST,
    }
}

fn is_localhost_domain(domain: &str) -> bool {
    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

/// Refuses an address literal the policy doesn't allow.
fn check_literal_ip(ip: IpAddr, allow_private: bool) -> Result<(), String> {
    if is_allowed_ip(ip, allow_private) {
        return Ok(());
    }
    if !allow_private && is_allowed_ip(ip, true) {
        return Err(format!(
            "OIDC endpoint IP {ip} is a private address: {PRIVATE_HINT}"
        ));
    }
    Err(format!("OIDC endpoint IP {ip} is not allowed"))
}

/// Why a host that resolved to `addrs` is refused, `None` when every address is allowed.
fn refused_resolution(addrs: &[SocketAddr], allow_private: bool) -> Option<String> {
    if addrs.iter().all(|a| is_allowed_ip(a.ip(), allow_private)) {
        return None;
    }
    if !allow_private && addrs.iter().all(|a| is_allowed_ip(a.ip(), true)) {
        return Some(format!(
            "OIDC host resolved to a private address: {PRIVATE_HINT}"
        ));
    }
    Some("OIDC endpoint resolved to a disallowed address".to_owned())
}

/// Validates an outbound OIDC request URL (discovery, `jwks_uri`, `token_endpoint`).
pub(crate) fn validate_outbound_url(raw: &str, allow_private: bool) -> Result<(), String> {
    let url = Url::parse(raw).map_err(|_| "invalid OIDC endpoint URL".to_owned())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("OIDC endpoint URL must not carry userinfo".to_owned());
    }
    let host = url
        .host()
        .ok_or_else(|| "OIDC endpoint URL must name a host".to_owned())?;
    match url.scheme() {
        "https" => {}
        "http" if allow_private && is_loopback_host(&host) => {}
        "http" if is_loopback_host(&host) => {
            return Err(format!(
                "OIDC endpoint URL is on this machine: {PRIVATE_HINT}"
            ));
        }
        _ => {
            return Err("OIDC endpoint URL must use https://".to_owned());
        }
    }
    match host {
        Host::Ipv4(v4) => check_literal_ip(IpAddr::V4(v4), allow_private)?,
        Host::Ipv6(v6) => check_literal_ip(IpAddr::V6(v6), allow_private)?,
        Host::Domain(domain) => {
            if domain.is_empty() {
                return Err("OIDC endpoint URL must name a host".to_owned());
            }
            if !allow_private && is_localhost_domain(domain) {
                return Err(
                    "OIDC endpoint on localhost requires KEMLOCK_SSO_ALLOW_PRIVATE".to_owned(),
                );
            }
        }
    }
    Ok(())
}

/// Custom `reqwest::dns::Resolve` enforcing SSRF IP rules and pinning resolved addresses on every
/// outbound OIDC connection.
#[derive(Clone, Copy, Debug)]
struct OidcDnsResolver {
    allow_private: bool,
}

impl reqwest::dns::Resolve for OidcDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let found =
                tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((host.as_str(), 0)))
                    .await;
            let addrs: Vec<SocketAddr> = match found {
                Ok(Ok(iter)) => iter.collect(),
                _ => {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::NotFound,
                        "OIDC host did not resolve",
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            };
            if addrs.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::NotFound,
                    "OIDC host did not resolve",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            if let Some(why) = refused_resolution(&addrs, allow_private) {
                let refused = io::Error::new(io::ErrorKind::PermissionDenied, why);
                return Err(Box::new(refused) as Box<dyn std::error::Error + Send + Sync>);
            }
            let boxed: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(boxed)
        })
    }
}

#[derive(Debug)]
enum SafeHttpError {
    Refused(String),
    Request(Box<dyn std::error::Error + Send + Sync>),
}

impl std::fmt::Display for SafeHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SafeHttpError::Refused(msg) => f.write_str(msg),
            SafeHttpError::Request(err) => std::fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for SafeHttpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SafeHttpError::Refused(_) => None,
            SafeHttpError::Request(err) => Some(err.as_ref()),
        }
    }
}

/// Outbound HTTP client for `openidconnect`: validates every URL (scheme, no userinfo, literal IP
/// policy) before delegating to a `reqwest::Client` configured with `.no_proxy()`,
/// `.redirect(Policy::none())`, and [`OidcDnsResolver`].
struct SafeHttpClient {
    inner: reqwest::Client,
    allow_private: bool,
}

impl<'c> AsyncHttpClient<'c> for SafeHttpClient {
    type Error = SafeHttpError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let url = request.uri().to_string();
            validate_outbound_url(&url, self.allow_private).map_err(SafeHttpError::Refused)?;
            let failed = |e: reqwest::Error| SafeHttpError::Request(Box::new(e));
            let request = reqwest::Request::try_from(request).map_err(failed)?;
            let mut response = self.inner.execute(request).await.map_err(failed)?;
            let too_large = || {
                SafeHttpError::Refused("the provider's answer is larger than 1 MiB".to_owned())
            };
            if response
                .content_length()
                .is_some_and(|length| length > MAX_RESPONSE as u64)
            {
                return Err(too_large());
            }
            let mut answer = openidconnect::http::Response::builder().status(response.status());
            for (name, value) in response.headers() {
                answer = answer.header(name, value);
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(failed)? {
                if body.len() + chunk.len() > MAX_RESPONSE {
                    return Err(too_large());
                }
                body.extend_from_slice(&chunk);
            }
            answer
                .body(body)
                .map_err(|e| SafeHttpError::Request(Box::new(e)))
        })
    }
}

/// The client `from_provider_metadata` builds: an authorization endpoint, and token and userinfo
/// endpoints the metadata may or may not name.
type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

struct Cached {
    fetched: Instant,
    metadata: Arc<CoreProviderMetadata>,
}

/// The turn to discover one issuer, holding its last failure: when, and what it said.
type Discovery = Arc<tokio::sync::Mutex<Option<(Instant, String)>>>;

/// What asks the provider at `issuer` to have the person sign in for this request. These two
/// parameters are added here and nowhere else, so each is sent once.
fn sign_in_params(issuer: &str) -> [(&'static str, &'static str); 2] {
    if takes_prompt_login(issuer) {
        // Both, as some providers know only one of them.
        [("prompt", "login"), ("max_age", "0")]
    } else {
        // The account chooser is the most Google makes a person do, and it says when they signed
        // in (`auth_time`) only when asked for that claim by name.
        [
            ("prompt", "select_account"),
            (
                "claims",
                r#"{"id_token":{"auth_time":{"essential":true}}}"#,
            ),
        ]
    }
}

/// An OpenID Connect relying party. Cheap to share; clone the `Arc` it lives in.
pub struct OidcClient {
    http: SafeHttpClient,
    cache: Mutex<HashMap<String, Cached>>,
    ttl: Duration,
    /// One discovery per issuer at a time. Issuers come from the settings, so there are few.
    discoveries: Mutex<HashMap<String, Discovery>>,
    /// When each issuer's keys were last fetched again because a logout token didn't verify.
    forced: Mutex<HashMap<String, Instant>>,
    /// The least time between two such fetches for one issuer.
    refresh_floor: Duration,
}

impl std::fmt::Debug for OidcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcClient").finish_non_exhaustive()
    }
}

/// An error and what caused it, joined: `Request failed: error sending request: connection refused`.
fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// Verifies an ID token as the client sees it: signature against the keys it was built with,
/// issuer, audience, expiry and nonce.
fn verify_id_token(
    oidc: &Client,
    compact: &str,
    nonce: &Nonce,
) -> Result<(), ClaimsVerificationError> {
    let id_token: CoreIdToken = compact
        .parse()
        .map_err(|e: serde_json::Error| ClaimsVerificationError::Other(e.to_string()))?;
    id_token
        .claims(&oidc.id_token_verifier(), nonce)
        .map(|_| ())
}

impl OidcClient {
    /// A client that follows no redirects, bypasses environment proxies, enforces `https://` and
    /// public addresses only, and gives up after 15 seconds.
    pub fn new() -> Result<Self, SsoError> {
        Self::allowing_private(false)
    }

    /// Builds an OIDC client that optionally allows private / loopback addresses (when the
    /// operator enables `KEMLOCK_SSO_ALLOW_PRIVATE`). Cloud metadata, link-local, `0.0.0.0/8`,
    /// unspecified, multicast, broadcast, and transition forms of those are always refused.
    pub fn allowing_private(allow_private: bool) -> Result<Self, SsoError> {
        crate::install_crypto_provider();
        let inner = reqwest::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(OidcDnsResolver { allow_private }))
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| SsoError::Provider(format!("can't build the HTTP client: {e}")))?;
        Ok(OidcClient {
            http: SafeHttpClient {
                inner,
                allow_private,
            },
            cache: Mutex::new(HashMap::new()),
            ttl: DEFAULT_CACHE_TTL,
            discoveries: Mutex::new(HashMap::new()),
            forced: Mutex::new(HashMap::new()),
            refresh_floor: DEFAULT_REFRESH_FLOOR,
        })
    }

    /// Changes how long discovery results are reused.
    pub fn with_cache_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Changes the least time between two key fetches a back-channel logout token may force.
    pub fn with_refresh_floor(mut self, floor: Duration) -> Self {
        self.refresh_floor = floor;
        self
    }

    /// Whether a logout token that didn't verify may force the issuer's keys to be fetched again
    /// now: once in [`OidcClient::with_refresh_floor`], however many forged tokens arrive.
    fn may_force_refresh(&self, issuer: &str) -> bool {
        let Ok(mut forced) = self.forced.lock() else {
            return false;
        };
        if forced
            .get(issuer)
            .is_some_and(|at| at.elapsed() < self.refresh_floor)
        {
            return false;
        }
        forced.insert(issuer.to_owned(), Instant::now());
        true
    }

    fn cached(&self, issuer: &str) -> Option<Arc<CoreProviderMetadata>> {
        self.cached_at(issuer).map(|(metadata, _)| metadata)
    }

    /// [`OidcClient::cached`] with when it was fetched.
    fn cached_at(&self, issuer: &str) -> Option<(Arc<CoreProviderMetadata>, Instant)> {
        let cache = self.cache.lock().ok()?;
        let entry = cache.get(issuer)?;
        (entry.fetched.elapsed() < self.ttl)
            .then(|| (Arc::clone(&entry.metadata), entry.fetched))
    }

    /// The provider's metadata and keys: from the cache, or discovered. `fresh` skips the cache.
    /// The flag returned says whether the metadata was fetched just now.
    async fn metadata(
        &self,
        issuer: &str,
        fresh: bool,
    ) -> Result<(Arc<CoreProviderMetadata>, bool), SsoError> {
        if !fresh && let Some(metadata) = self.cached(issuer) {
            return Ok((metadata, false));
        }
        let asked = Instant::now();
        let turn = self
            .discoveries
            .lock()
            .map_err(|_| SsoError::Provider("discovery state is unusable".to_owned()))?
            .entry(issuer.to_owned())
            .or_default()
            .clone();
        let mut failed = turn.lock().await;
        // Whoever had the turn may have done the fetch while this one waited for it.
        if let Some((metadata, fetched)) = self.cached_at(issuer)
            && (!fresh || fetched >= asked)
        {
            return Ok((metadata, fetched >= asked));
        }
        if let Some((at, why)) = &*failed
            && at.elapsed() < FAILURE_MEMORY
        {
            return Err(SsoError::Provider(why.clone()));
        }
        let issuer_url = IssuerUrl::new(issuer.to_owned())
            .map_err(|e| SsoError::Provider(format!("the issuer URL is invalid: {e}")))?;
        let metadata = match CoreProviderMetadata::discover_async(issuer_url, &self.http).await {
            Ok(metadata) => metadata,
            Err(error) => {
                let why = format!("discovery failed: {}", describe(&error));
                *failed = Some((Instant::now(), why.clone()));
                return Err(SsoError::Provider(why));
            }
        };
        *failed = None;
        let metadata = Arc::new(metadata);
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(
                issuer.to_owned(),
                Cached {
                    fetched: Instant::now(),
                    metadata: Arc::clone(&metadata),
                },
            );
        }
        Ok((metadata, true))
    }

    fn client(
        metadata: &CoreProviderMetadata,
        config: &ClientConfig,
        redirect_uri: &str,
    ) -> Result<Client, SsoError> {
        let redirect = RedirectUrl::new(redirect_uri.to_owned())
            .map_err(|e| SsoError::Provider(format!("the redirect URI is invalid: {e}")))?;
        Ok(CoreClient::from_provider_metadata(
            metadata.clone(),
            ClientId::new(config.client_id.clone()),
            config.client_secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(redirect))
    }
}

impl OidcProvider for OidcClient {
    async fn authorization_url(
        &self,
        client: &ClientConfig,
        request: &AuthorizationRequest,
    ) -> Result<String, SsoError> {
        let (metadata, _) = self.metadata(&client.issuer, false).await?;
        let oidc = Self::client(&metadata, client, &request.redirect_uri)?;
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(
            request.code_verifier.clone(),
        ));
        let (state, nonce) = (request.state.clone(), request.nonce.clone());
        let mut builder = oidc
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || CsrfToken::new(state),
                move || Nonce::new(nonce),
            )
            .set_pkce_challenge(challenge);
        // Every sign-in is asked to be made anew, not only for the provider's cookie: without
        // this anyone at an unlocked browser, or an app on the phone that started the flow itself,
        // gets a session with no one doing anything. The ID token then says when that was
        // (`auth_time`).
        for (name, value) in sign_in_params(&client.issuer) {
            builder = builder.add_extra_param(name, value);
        }
        // `openid` is always asked for; the others are the admin's.
        for scope in client.scopes.iter().filter(|s| s.as_str() != "openid") {
            builder = builder.add_scope(Scope::new(scope.clone()));
        }
        let (url, _state, _nonce) = builder.url();
        Ok(url.to_string())
    }

    async fn exchange(
        &self,
        client: &ClientConfig,
        request: &CodeExchange,
    ) -> Result<IdentityClaims, SsoError> {
        let (metadata, fetched_now) = self.metadata(&client.issuer, false).await?;
        let oidc = Self::client(&metadata, client, &request.redirect_uri)?;
        let response = oidc
            .exchange_code(AuthorizationCode::new(request.code.clone()))
            .map_err(|e| SsoError::Provider(format!("the provider has no token endpoint: {e}")))?
            .set_pkce_verifier(PkceCodeVerifier::new(request.code_verifier.clone()))
            .request_async(&self.http)
            .await
            .map_err(|e| {
                SsoError::Provider(format!("the token request failed: {}", describe(&e)))
            })?;
        // Keep the ID token as the compact string it came as, and nothing else of the response.
        let compact = response
            .id_token()
            .map(ToString::to_string)
            .ok_or_else(|| SsoError::Token("the provider sent no ID token".to_owned()))?;
        drop(response);

        // The provider's signing key may have rotated since its keys were cached: on a signature
        // failure, fetch them again once and verify the same token (the code is spent already).
        let nonce = Nonce::new(request.nonce.clone());
        match verify_id_token(&oidc, &compact, &nonce) {
            Ok(()) => {}
            Err(ClaimsVerificationError::SignatureVerification(_)) if !fetched_now => {
                let (metadata, _) = self.metadata(&client.issuer, true).await?;
                let oidc = Self::client(&metadata, client, &request.redirect_uri)?;
                verify_id_token(&oidc, &compact, &nonce)
                    .map_err(|e| SsoError::Token(describe(&e)))?;
            }
            Err(e) => return Err(SsoError::Token(describe(&e))),
        }

        // Verified: read the claims `openidconnect` doesn't model from the same token's payload.
        let (_, payload, _) = split(&compact)
            .ok_or_else(|| SsoError::Token("the ID token isn't a JWT".to_owned()))?;
        let payload = decode_object(payload)
            .ok_or_else(|| SsoError::Token("the ID token payload isn't JSON".to_owned()))?;
        identity_claims(&payload)
    }

    async fn validate_logout_token(
        &self,
        client: &ClientConfig,
        token: &str,
    ) -> Result<LogoutClaims, SsoError> {
        // Anyone can post a token here: one that isn't even meant for this client costs the
        // provider nothing.
        logout::check_addressed(token, &client.issuer, &client.client_id)?;
        let (metadata, fetched_now) = self.metadata(&client.issuer, false).await?;
        let mut payload = logout::verify_signature(token, metadata.jwks());
        let mut issuer = metadata.issuer().to_string();
        if matches!(payload, Err(SignatureError::NoKey | SignatureError::Bad))
            && !fetched_now
            && self.may_force_refresh(&client.issuer)
        {
            let (metadata, _) = self.metadata(&client.issuer, true).await?;
            payload = logout::verify_signature(token, metadata.jwks());
            issuer = metadata.issuer().to_string();
        }
        let payload = payload.map_err(|e| SsoError::Token(format!("logout token: {e}")))?;
        logout::check_claims(
            &payload,
            &issuer,
            &client.client_id,
            OffsetDateTime::now_utc().unix_timestamp(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    /// A server on this machine that answers one request with `size` bytes.
    fn answers(size: usize) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let url = format!("http://{}/", listener.local_addr().expect("an address"));
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepts");
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            // No length: the answer ends when the connection does.
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n");
            let _ = stream.write_all(&vec![b'a'; size]);
        });
        url
    }

    #[tokio::test]
    async fn an_answer_over_the_limit_is_not_read_into_memory() {
        let client = OidcClient::allowing_private(true).expect("builds");
        let get = |url: String| {
            openidconnect::http::Request::get(url)
                .body(Vec::new())
                .expect("a request")
        };
        let small = AsyncHttpClient::call(&client.http, get(answers(64))).await;
        assert_eq!(small.expect("read").body().len(), 64);
        let large = AsyncHttpClient::call(&client.http, get(answers(MAX_RESPONSE + 1))).await;
        assert!(matches!(large, Err(SafeHttpError::Refused(_))));
    }

    fn ip(s: &str) -> IpAddr {
        IpAddr::from_str(s).expect("valid IP")
    }

    #[test]
    fn cloud_metadata_and_never_dialled_addresses_are_always_blocked() {
        for addr in [
            "169.254.169.254",
            "169.254.0.1",
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "0.0.0.0",
            "0.10.20.30",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "fe80::1",
            "fec0::1",
            "fd00:ec2::254",
            "ff02::1",
            "2001:0::1",
            "::ffff:169.254.169.254",
            "::ffff:0.0.0.0",
            "::ffff:0:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::169.254.169.254",
            "64:ff9b:1:a9fe:00a9:fe00:0808:0808",
            "64:ff9b:1::8.8.8.8",
            "2002:a9fe:a9fe::1",
        ] {
            let parsed = ip(addr);
            assert!(is_never_dialled(parsed), "{addr} must be never_dialled");
            assert!(
                !is_allowed_ip(parsed, false),
                "{addr} must be blocked when allow_private=false"
            );
            assert!(
                !is_allowed_ip(parsed, true),
                "{addr} must be blocked even when allow_private=true"
            );
        }
    }

    #[test]
    fn private_and_loopback_addresses_require_opt_in() {
        for addr in [
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.10",
            "127.0.0.1",
            "::1",
            "fd12:3456:789a::1",
            "::ffff:10.0.0.1",
            "100.64.0.1",
            "100.101.102.103",
            "100.127.255.254",
            "::ffff:100.64.0.1",
        ] {
            let parsed = ip(addr);
            assert!(
                !is_allowed_ip(parsed, false),
                "{addr} blocked when allow_private=false"
            );
            assert!(
                is_allowed_ip(parsed, true),
                "{addr} allowed when allow_private=true"
            );
        }
        for public in ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"] {
            let parsed = ip(public);
            assert!(is_allowed_ip(parsed, false), "{public}");
            assert!(is_allowed_ip(parsed, true), "{public}");
        }
    }

    #[test]
    fn outbound_url_validation_enforces_https_no_userinfo_and_ip_policy() {
        assert!(
            validate_outbound_url(
                "https://idp.example.org/.well-known/openid-configuration",
                false
            )
            .is_ok()
        );
        assert!(validate_outbound_url("https://idp.example.org/token", true).is_ok());
        assert!(validate_outbound_url("https://10.0.0.5/jwks", true).is_ok());
        assert!(validate_outbound_url("http://localhost:8081/token", true).is_ok());
        assert!(validate_outbound_url("http://127.0.0.1:8081/token", true).is_ok());
        assert!(validate_outbound_url("http://[::1]:8081/token", true).is_ok());

        for bad_always in [
            "http://idp.example.org/token",
            "http://10.0.0.5/token",
            "https://user:pass@idp.example.org/token",
            "https://user@idp.example.org/token",
            "https://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/meta-data/",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://[fe80::1]/jwks",
            "https://0.0.0.0/jwks",
            "https://[::ffff:169.254.169.254]/jwks",
            "ftp://idp.example.org/jwks",
        ] {
            assert!(
                validate_outbound_url(bad_always, false).is_err(),
                "{bad_always} (allow_private=false)"
            );
            assert!(
                validate_outbound_url(bad_always, true).is_err(),
                "{bad_always} (allow_private=true)"
            );
        }

        for bad_default_only in [
            "http://localhost:8081/token",
            "https://localhost:8081/token",
            "http://127.0.0.1:8081/token",
            "https://127.0.0.1:8081/token",
            "https://[::1]:8081/token",
            "https://10.0.0.5/token",
            "https://192.168.1.5/token",
            "https://[fd12:3456::1]/token",
        ] {
            assert!(
                validate_outbound_url(bad_default_only, false).is_err(),
                "{bad_default_only} must be refused by default"
            );
        }
    }

    #[tokio::test]
    async fn default_client_refuses_loopback_provider_without_opt_in() {
        let provider = crate::testing::FakeProvider::start("kemlock", Some("secret"))
            .await
            .expect("provider starts");
        let client = OidcClient::new().expect("builds");
        let cfg = ClientConfig {
            issuer: provider.issuer().to_owned(),
            client_id: "kemlock".to_owned(),
            client_secret: Some("secret".to_owned()),
            scopes: vec!["email".to_owned()],
        };
        let req = AuthorizationRequest {
            state: "state".to_owned(),
            nonce: "nonce".to_owned(),
            code_verifier: "verifier-0123456789abcdefghijklmnopqrstuvwxyz".to_owned(),
            redirect_uri: "https://kemlock.test/kem/v1/auth/sso/callback".to_owned(),
        };
        let err = client
            .authorization_url(&cfg, &req)
            .await
            .expect_err("loopback must be blocked when allow_private=false");
        assert!(
            matches!(&err, SsoError::Provider(msg) if msg.contains("KEMLOCK_SSO_ALLOW_PRIVATE")),
            "{err:?}"
        );
    }

    #[test]
    fn google_is_never_sent_the_prompt_it_does_not_document() {
        for issuer in ["https://accounts.google.com", "https://accounts.google.com/"] {
            let sent = sign_in_params(issuer);
            assert_eq!(sent[0], ("prompt", "select_account"), "{issuer}");
            assert_eq!(sent[1].0, "claims");
            let claims: serde_json::Value = serde_json::from_str(sent[1].1).expect("JSON");
            assert_eq!(claims["id_token"]["auth_time"]["essential"], true);
        }
        for issuer in [
            "https://login.microsoftonline.com/tenant/v2.0",
            "https://accounts.google.com.example.org",
            "https://id.example.co",
        ] {
            assert_eq!(
                sign_in_params(issuer),
                [("prompt", "login"), ("max_age", "0")],
                "{issuer}"
            );
        }
    }

    #[test]
    fn a_refused_private_address_names_the_setting() {
        let addr = |s: &str| SocketAddr::new(ip(s), 0);
        for private in ["192.168.1.10", "127.0.0.1", "fd12:3456:789a::1"] {
            let why = refused_resolution(&[addr(private)], false).expect("refused");
            assert!(why.contains("KEMLOCK_SSO_ALLOW_PRIVATE"), "{why}");
            assert_eq!(refused_resolution(&[addr(private)], true), None);
            let why = check_literal_ip(ip(private), false).expect_err("refused");
            assert!(why.contains("KEMLOCK_SSO_ALLOW_PRIVATE"), "{why}");
        }
        // The setting would not help with these, alone or beside a private address.
        for addrs in [
            vec![addr("169.254.169.254")],
            vec![addr("10.0.0.1"), addr("169.254.169.254")],
        ] {
            let why = refused_resolution(&addrs, false).expect("refused");
            assert!(!why.contains("KEMLOCK_SSO_ALLOW_PRIVATE"), "{why}");
        }
        assert_eq!(refused_resolution(&[addr("93.184.216.34")], false), None);
    }

    #[tokio::test]
    async fn malicious_jwks_uri_pointing_at_imds_is_blocked_even_with_allow_private() {
        use axum::{Json, Router, routing::get};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let issuer = format!("http://127.0.0.1:{}", addr.port());
        let issuer_copy = issuer.clone();
        let app = Router::new().route(
            "/.well-known/openid-configuration",
            get(move || {
                let iss = issuer_copy.clone();
                async move {
                    Json(serde_json::json!({
                        "issuer": iss,
                        "authorization_endpoint": format!("{iss}/authorize"),
                        "token_endpoint": format!("{iss}/token"),
                        "jwks_uri": "https://169.254.169.254/latest/meta-data/iam",
                        "response_types_supported": ["code"],
                        "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["ES256"]
                    }))
                }
            }),
        );
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = OidcClient::allowing_private(true).expect("builds");
        let cfg = ClientConfig {
            issuer,
            client_id: "kemlock".to_owned(),
            client_secret: None,
            scopes: vec!["email".to_owned()],
        };
        let req = AuthorizationRequest {
            state: "state".to_owned(),
            nonce: "nonce".to_owned(),
            code_verifier: "verifier-0123456789abcdefghijklmnopqrstuvwxyz".to_owned(),
            redirect_uri: "https://kemlock.test/kem/v1/auth/sso/callback".to_owned(),
        };
        let err = client
            .authorization_url(&cfg, &req)
            .await
            .expect_err("IMDS jwks_uri must be refused");
        assert!(
            matches!(&err, SsoError::Provider(msg) if msg.contains("169.254.169.254") || msg.contains("not allowed")),
            "{err:?}"
        );
        handle.abort();
    }
}
