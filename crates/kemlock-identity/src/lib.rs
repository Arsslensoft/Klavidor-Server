//! Klavidor Server's identity adapters: the OpenID Connect relying party and the DNS lookup behind
//! the domain proof.
//!
//! - [`OidcClient`] implements `kemlock_app::sso::OidcProvider` over the `openidconnect` crate:
//!   discovery, the authorization code flow with PKCE and a nonce, ID token validation (and
//!   `amr`, `groups` and `sid` read from the verified token) and back-channel logout tokens.
//! - [`DnsTxtResolver`] implements `kemlock_app::sso::TxtLookup` over `hickory-resolver`, for the
//!   `kemlock-verification=<token>` TXT record an admin publishes to prove an email domain.
//! - [`WebAuthnRp`] implements `kemlock_app::passkeys::WebAuthn` over `webauthn-rs-core`: passkey and
//!   security-key registration and sign-in for this server's own domain (ML-DSA keys, which the
//!   library can't read, checked by `webauthn_mldsa`), and
//!   [`authenticator::SoftwareAuthenticator`] plays the authenticator in tests.
//! - [`testing`] has [`FakeProvider`](testing::FakeProvider), an in-process OpenID Connect
//!   provider for tests, and an ES256 signer.
//!
//! SSO decides who may sign in; nothing here touches a vault key. SAML providers connect through
//! an OpenID Connect broker such as Keycloak or Authentik.

pub mod authenticator;
pub mod dns;
pub mod logout;
pub mod oidc;
pub mod testing;
pub mod token;
pub mod webauthn;
mod webauthn_mldsa;

pub use dns::DnsTxtResolver;
pub use oidc::OidcClient;
pub use webauthn::WebAuthnRp;

/// Makes aws-lc-rs the process's TLS provider, so that X25519MLKEM768, the post-quantum hybrid, is
/// the first key exchange offered. `reqwest` 0.12 is built without a provider of its own and
/// panics when none is installed. Does nothing when one is installed already, so a program calls it
/// first in `main` and whatever builds an HTTP client may call it again.
pub fn install_crypto_provider() {
    // An error only says that a provider is there already.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// The HTTP client crate the relying party uses (`reqwest` 0.12, as `openidconnect` re-exports it),
/// for tests that play a browser against a real provider.
pub use openidconnect::reqwest;
