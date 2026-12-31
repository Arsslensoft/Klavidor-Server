//! The `deviceProof` member of the requests that take one, and the routes that give out tokens
//! (`docs/crypto.md`, "Device proofs: DPoP and the second device key"). What a proof means for a
//! device is `kemlock_app::devices::pq_proof`'s to say.

use crate::dto::decode;
use crate::problem::Problem;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use kemlock_app::devices::pq_proof::{self, DeviceProof, KeyHash, Purpose, Shown};
use serde::Deserialize;
use std::convert::Infallible;
use utoipa::ToSchema;

/// The second device key and what it signed, as one member of a request body.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceProofDto {
    /// The public key, 2,592 bytes, base64url without padding.
    pub public_key: String,
    /// The signature, 4,627 bytes, base64url without padding.
    pub signature: String,
}

impl std::fmt::Debug for DeviceProofDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceProofDto").finish_non_exhaustive()
    }
}

/// Decodes the member, where one was sent. A malformed one is refused as a malformed body, so
/// routes ask before they look anything up or use anything up.
pub(crate) fn decoded(sent: Option<&DeviceProofDto>) -> Result<Option<DeviceProof>, Problem> {
    sent.map(|dto| {
        let public_key = decode("deviceProof.publicKey", &dto.public_key)?;
        let signature = decode("deviceProof.signature", &dto.signature)?;
        DeviceProof::new(public_key, signature).ok_or_else(|| {
            Problem::bad_request("deviceProof has a public key or a signature of the wrong length")
        })
    })
    .transpose()
}

/// The `DPoP` header of the request as the text it was sent as, which a device proof signs. The
/// extractor beside it (`Proof`, `RefreshProof`) is what checks the header: it refuses a request
/// without exactly one.
#[derive(Clone)]
pub(crate) struct DpopText(pub(crate) String);

impl<S: Send + Sync> FromRequestParts<S> for DpopText {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Infallible> {
        let text = parts
            .headers
            .get("dpop")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        Ok(DpopText(text.to_owned()))
    }
}

/// What the request showed of the second key, for the use cases.
pub(crate) fn shown<'a>(proof: Option<&'a DeviceProof>, dpop: &'a DpopText) -> Option<Shown<'a>> {
    proof.map(|proof| Shown {
        proof,
        dpop: &dpop.0,
    })
}

/// Verifies the proof of a sign-in request over `subject` and answers the hash of its key, which
/// the registration keeps if this request gives tokens. Routes call it after their rate limits
/// and before anything that works once is used up, so a refused proof costs the person nothing.
pub(crate) fn at_sign_in(
    proof: Option<&DeviceProof>,
    dpop: &DpopText,
    subject: &[u8],
) -> Result<Option<KeyHash>, Problem> {
    let hash = pq_proof::proven(shown(proof, dpop), Purpose::SignIn, subject)?;
    Ok(hash)
}

/// One route that gives out tokens.
#[derive(Debug)]
pub struct TokenRoute {
    pub method: &'static str,
    pub path: &'static str,
    /// What its device proof is for; `None` for a route that takes none, because a fresh proof
    /// was just given there or the tokens stay under what the device holds.
    pub purpose: Option<Purpose>,
    /// The request member whose decoded bytes the proof signs.
    pub subject: Option<&'static str>,
}

const fn proving(path: &'static str, purpose: Purpose, subject: &'static str) -> TokenRoute {
    TokenRoute {
        method: "post",
        path,
        purpose: Some(purpose),
        subject: Some(subject),
    }
}

const fn without(method: &'static str, path: &'static str) -> TokenRoute {
    TokenRoute {
        method,
        path,
        purpose: None,
        subject: None,
    }
}

/// Every route that gives out tokens. `tests/device_proof.rs` fails for one that is in the
/// served document and not here.
pub const TOKEN_ROUTES: &[TokenRoute] = &[
    proving("/kem/v1/auth/opaque/finish", Purpose::SignIn, "loginState"),
    // `loginState` where that is the one the server reads.
    proving(
        "/kem/v2/auth/login/finish",
        Purpose::SignIn,
        "loginStateToken",
    ),
    // One login state for both protocols: the subject is the whole value.
    proving(
        "/kem/v2/auth/sign-in/finish",
        Purpose::SignIn,
        "loginState",
    ),
    proving("/kem/v1/auth/passkey/verify", Purpose::SignIn, "challenge"),
    proving("/kem/v1/auth/sso/finish", Purpose::SignIn, "code"),
    proving("/kem/v1/auth/device/verify", Purpose::SignIn, "challenge"),
    proving("/kem/v1/auth/two-factor", Purpose::SignIn, "challenge"),
    proving(
        "/kem/v1/auth/two-factor/email",
        Purpose::SignIn,
        "challenge",
    ),
    proving(
        "/kem/v1/auth/two-factor/webauthn",
        Purpose::SignIn,
        "challenge",
    ),
    proving(
        "/kem/v1/auth/two-factor/recovery",
        Purpose::SignIn,
        "challenge",
    ),
    proving("/kem/v1/auth/token", Purpose::Refresh, "refreshToken"),
    proving(
        "/kem/v1/auth/device-key/verify",
        Purpose::DeviceKeySignIn,
        "challenge",
    ),
    proving(
        "/kem/v1/agents/runner/token/refresh",
        Purpose::Refresh,
        "refreshToken",
    ),
    without("put", "/kem/v1/account/password"),
    without("delete", "/kem/v1/account/password"),
    without("put", "/kem/v1/account/opaque-epoch/finish"),
    without("post", "/kem/v1/account/rotation"),
    without("post", "/kem/v1/agents/pair/{pairingId}/claim"),
    without("post", "/kem/v1/agents/pair/sas/{sasId}/claim"),
];
