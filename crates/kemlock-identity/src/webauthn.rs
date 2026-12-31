//! The WebAuthn relying party: [`WebAuthnRp`] implements `kemlock_app::passkeys::WebAuthn` over
//! `webauthn-rs-core`.
//!
//! The relying party is this server at its `KEMLOCK_DOMAIN`: the relying party id is the domain's host and
//! the one allowed origin is its scheme, host and port. The core is used directly rather than
//! through the `webauthn-rs` wrapper, because the two kinds of credential need different policies
//! and the wrapper fixes one:
//!
//! | | passkey | security key |
//! |---|---|---|
//! | user verification | required | discouraged |
//! | discoverable credential | required | no |
//! | `appid` extension | no | `<KEMLOCK_DOMAIN>/app-id.json` |
//! | attestation | none | none |
//!
//! Every ceremony is stateless here: the registration and authentication state the core makes
//! goes out as JSON bytes, and the caller keeps it (the stored challenge, or a sealed value) until
//! the answer comes. A stored credential is the core's `Credential` as JSON: the public key, the
//! signature counter and the backup flags.
//!
//! Answers arrive as `PublicKeyCredential.toJSON()`; the members of `response` are read under any
//! letter case (`AttestationObject`, `clientDataJson`).
//!
//! The core can't read ML-DSA keys, so `webauthn_mldsa` checks those answers and this file sends
//! each one to the right of the two: a registration by the algorithm its key names, a sign-in by
//! the stored credential it names. The core only ever sees its own credentials. Offering ML-DSA
//! to authenticators is off in this release ([`OFFER_ML_DSA`]); ML-DSA credentials already stored
//! sign in whatever it says, so that a server can go back to this release after one that offered
//! them.

use crate::webauthn_mldsa::{
    self as mldsa, MlDsaCredential, Party, PendingRegistration, PendingSignIn,
};
use kemlock_app::b64url;
use kemlock_app::passkeys::{
    Assertion, CredentialKind, NewCredential, RegistrationStart, ResponseIds, Started, WebAuthn,
    WebAuthnError,
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use std::time::Duration;
use url::Url;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, AuthenticationState, COSEAlgorithm, Credential,
    PublicKeyCredential, RegisterPublicKeyCredential, RegistrationState,
    RequestAuthenticationExtensions, RequestRegistrationExtensions, UserVerificationPolicy,
};

/// Whether registrations offer ML-DSA. Off until a release that reads ML-DSA credentials, this
/// one, has been out: a server that went back to a release before it couldn't sign them in.
const OFFER_ML_DSA: bool = false;

/// How long a browser is asked to wait for the authenticator.
const TIMEOUT: Duration = Duration::from_secs(60);

/// The name the relying party gives itself, which an authenticator may show.
const RP_NAME: &str = "Klavidor";

/// The members of `response` whose letter case clients vary, as the core reads them.
const RESPONSE_MEMBERS: [&str; 6] = [
    "attestationObject",
    "clientDataJSON",
    "authenticatorData",
    "signature",
    "userHandle",
    "transports",
];

/// This server as a WebAuthn relying party.
#[derive(Clone, Debug)]
pub struct WebAuthnRp {
    core: WebauthnCore,
    rp_id: String,
    app_id: String,
    origin: Url,
    offer_mldsa: bool,
}

impl WebAuthnRp {
    /// The relying party for the server at `domain` (`KEMLOCK_DOMAIN`, such as `https://vault.example.org`):
    /// its host is the relying party id, and its origin the only one answers may come from.
    pub fn new(domain: &str) -> Result<Self, WebAuthnError> {
        let url = Url::parse(domain.trim())
            .map_err(|_| WebAuthnError::Failed("KEMLOCK_DOMAIN isn't a URL".to_owned()))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(WebAuthnError::Failed(
                "KEMLOCK_DOMAIN must be an http or https address".to_owned(),
            ));
        }
        let rp_id = url
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| WebAuthnError::Failed("KEMLOCK_DOMAIN has no host".to_owned()))?
            .to_owned();
        let origin = Url::parse(&url.origin().ascii_serialization())
            .map_err(|_| WebAuthnError::Failed("KEMLOCK_DOMAIN has no origin".to_owned()))?;
        let app_id = format!("{}/app-id.json", domain.trim().trim_end_matches('/'));
        Ok(WebAuthnRp {
            core: WebauthnCore::new_unsafe_experts_only(
                RP_NAME,
                &rp_id,
                vec![origin.clone()],
                TIMEOUT,
                Some(false),
                Some(false),
            ),
            rp_id,
            app_id,
            origin,
            offer_mldsa: OFFER_ML_DSA,
        })
    }

    /// The same relying party, offering ML-DSA at registration whatever [`OFFER_ML_DSA`] says.
    /// For the tests; the server never calls it.
    #[doc(hidden)]
    #[must_use]
    pub fn offering_mldsa(mut self) -> Self {
        self.offer_mldsa = true;
        self
    }

    fn party(&self) -> Party<'_> {
        Party {
            rp_id: &self.rp_id,
            origin: &self.origin,
        }
    }

    /// The relying party id: the host of the server's domain.
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// The address the `appid` extension names: `<KEMLOCK_DOMAIN>/app-id.json`.
    pub fn app_id(&self) -> &str {
        &self.app_id
    }
}

fn failed(e: impl std::fmt::Display) -> WebAuthnError {
    WebAuthnError::Failed(e.to_string())
}

fn refused(e: impl std::fmt::Display) -> WebAuthnError {
    WebAuthnError::Refused(e.to_string())
}

/// The response as the core's serde types read it: the members of `response` under their
/// standard names whatever the client's case, `rawId` filled from `id`, and one spelling of the
/// extension results.
fn normalised(response: &[u8], assertion: bool) -> Result<Value, WebAuthnError> {
    let mut value: Value = serde_json::from_slice(response)
        .map_err(|_| WebAuthnError::Malformed("the response isn't JSON"))?;
    let top = value
        .as_object_mut()
        .ok_or(WebAuthnError::Malformed("the response isn't a JSON object"))?;
    if !top.contains_key("rawId")
        && let Some(id) = top.get("id").cloned()
    {
        top.insert("rawId".to_owned(), id);
    }
    if top.contains_key("extensions") {
        top.remove("clientExtensionResults");
    }
    let inner = top
        .get_mut("response")
        .and_then(Value::as_object_mut)
        .ok_or(WebAuthnError::Malformed(
            "the response has no response member",
        ))?;
    rename_members(inner);
    if assertion {
        inner.entry("userHandle".to_owned()).or_insert(Value::Null);
    }
    Ok(value)
}

fn rename_members(inner: &mut Map<String, Value>) {
    let keys: Vec<String> = inner.keys().cloned().collect();
    for key in keys {
        let Some(canonical) = RESPONSE_MEMBERS
            .iter()
            .find(|member| member.eq_ignore_ascii_case(&key))
        else {
            continue;
        };
        if *canonical == key {
            continue;
        }
        if let Some(moved) = inner.remove(&key) {
            inner.entry((*canonical).to_owned()).or_insert(moved);
        }
    }
}

fn registration_response(response: &[u8]) -> Result<RegisterPublicKeyCredential, WebAuthnError> {
    serde_json::from_value(normalised(response, false)?)
        .map_err(|_| WebAuthnError::Malformed("the registration response isn't valid"))
}

fn assertion_response(response: &[u8]) -> Result<PublicKeyCredential, WebAuthnError> {
    serde_json::from_value(normalised(response, true)?)
        .map_err(|_| WebAuthnError::Malformed("the sign-in response isn't valid"))
}

fn credential_of(blob: &[u8]) -> Result<Credential, WebAuthnError> {
    serde_json::from_slice(blob)
        .map_err(|_| WebAuthnError::Malformed("a stored credential isn't valid"))
}

/// The core's state from inside one of ours. Through bytes, so the core reads it exactly as it
/// reads a state on its own.
fn inner_state<T: DeserializeOwned>(state: &Value, why: &'static str) -> Result<T, WebAuthnError> {
    serde_json::to_vec(state)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or(WebAuthnError::Malformed(why))
}

/// Puts the ML-DSA algorithms ahead of the core's in the creation options, and returns every
/// algorithm they then offer.
fn add_mldsa(options: &mut Value) -> Result<Vec<i64>, WebAuthnError> {
    let params = options
        .get_mut("pubKeyCredParams")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| WebAuthnError::Failed("the options offer no algorithm".to_owned()))?;
    let ours = mldsa::ALGORITHMS.map(|alg| json!({"type": "public-key", "alg": alg}));
    params.splice(0..0, ours);
    Ok(params
        .iter()
        .filter_map(|param| param.get("alg").and_then(Value::as_i64))
        .collect())
}

impl WebAuthn for WebAuthnRp {
    fn start_registration(
        &self,
        request: &RegistrationStart<'_>,
    ) -> Result<Started, WebAuthnError> {
        let (policy, resident) = match request.kind {
            CredentialKind::Passkey => (UserVerificationPolicy::Required, true),
            CredentialKind::SecurityKey => (UserVerificationPolicy::Discouraged_DO_NOT_USE, false),
        };
        let exclude: Vec<Vec<u8>> = request.exclude.to_vec();
        let builder = self
            .core
            .new_challenge_register_builder(
                request.user_handle,
                request.user_name,
                request.display_name,
            )
            .map_err(failed)?
            .attestation(AttestationConveyancePreference::None)
            .credential_algorithms(COSEAlgorithm::secure_algs())
            .require_resident_key(resident)
            .authenticator_attachment(None)
            .user_verification_policy(policy)
            .reject_synchronised_authenticators(false)
            .exclude_credentials((!exclude.is_empty()).then_some(exclude))
            .hints(None)
            .extensions(Some(RequestRegistrationExtensions {
                cred_protect: None,
                uvm: None,
                cred_props: Some(true),
                min_pin_length: None,
                hmac_create_secret: None,
            }));
        let (challenge, state) = self
            .core
            .generate_challenge_register(builder)
            .map_err(failed)?;
        let mut options = serde_json::to_value(&challenge.public_key).map_err(failed)?;
        let state = if self.offer_mldsa {
            let offered = add_mldsa(&mut options)?;
            serde_json::to_vec(&PendingRegistration::new(
                request.kind,
                serde_json::to_value(&state).map_err(failed)?,
                mldsa::challenge_of(&options)?,
                offered,
                request.exclude,
            ))
        } else {
            serde_json::to_vec(&state)
        }
        .map_err(failed)?;
        Ok(Started { options, state })
    }

    fn finish_registration(
        &self,
        kind: CredentialKind,
        state: &[u8],
        response: &[u8],
    ) -> Result<NewCredential, WebAuthnError> {
        const BAD_STATE: &str = "the registration state isn't valid";
        let (pending, state): (Option<PendingRegistration>, RegistrationState) =
            match mldsa::tagged(state) {
                Some(value) => {
                    let pending = PendingRegistration::open(value, kind)?;
                    let inner = inner_state(&pending.library, BAD_STATE)?;
                    (Some(pending), inner)
                }
                None => (
                    None,
                    serde_json::from_slice(state)
                        .map_err(|_| WebAuthnError::Malformed(BAD_STATE))?,
                ),
            };
        let response = registration_response(response)?;
        if let Some(pending) = &pending
            && mldsa::claims_mldsa(&response)
        {
            let credential = mldsa::register(self.party(), pending, &response)?;
            return Ok(NewCredential {
                credential: serde_json::to_vec(&credential).map_err(failed)?,
                credential_id: credential.cred_id,
            });
        }
        let credential = self
            .core
            .register_credential(&response, &state, None)
            .map_err(refused)?;
        Ok(NewCredential {
            credential: serde_json::to_vec(&credential).map_err(failed)?,
            credential_id: credential.cred_id,
        })
    }

    fn start_authentication(
        &self,
        kind: CredentialKind,
        credentials: &[&[u8]],
    ) -> Result<Started, WebAuthnError> {
        // The core gets its own credentials; ours are only listed beside them.
        let mut library: Vec<Credential> = Vec::new();
        let mut ours: Vec<Vec<u8>> = Vec::new();
        for blob in credentials {
            match mldsa::tagged(blob) {
                // One of ours that can't be used is left out: it mustn't stop the others.
                Some(value) => ours.extend(MlDsaCredential::load(value).map(|c| c.cred_id)),
                None => library.push(credential_of(blob)?),
            }
        }
        if !credentials.is_empty() && library.is_empty() && ours.is_empty() {
            return Err(WebAuthnError::Malformed("a stored credential isn't valid"));
        }
        let (policy, extensions) = match kind {
            CredentialKind::Passkey => (UserVerificationPolicy::Required, None),
            CredentialKind::SecurityKey => (
                UserVerificationPolicy::Discouraged_DO_NOT_USE,
                Some(RequestAuthenticationExtensions {
                    appid: Some(self.app_id.clone()),
                    uvm: None,
                    hmac_get_secret: None,
                }),
            ),
        };
        let builder = self
            .core
            .new_challenge_authenticate_builder(library, Some(policy))
            .map_err(failed)?
            .extensions(extensions)
            .allow_backup_eligible_upgrade(true)
            .hints(None);
        let (challenge, state) = self
            .core
            .generate_challenge_authenticate(builder)
            .map_err(failed)?;
        let mut options = serde_json::to_value(&challenge.public_key).map_err(failed)?;
        // A listed ML-DSA credential is answered against our state. Every other state, a
        // discoverable sign-in's too, is the core's own, which every release reads and writes.
        let state = if !ours.is_empty() {
            options
                .get_mut("allowCredentials")
                .and_then(Value::as_array_mut)
                .ok_or_else(|| {
                    WebAuthnError::Failed("the options list no credentials".to_owned())
                })?
                .extend(
                    ours.iter()
                        .map(|id| json!({"type": "public-key", "id": b64url::encode(id)})),
                );
            serde_json::to_vec(&PendingSignIn::new(
                kind,
                serde_json::to_value(&state).map_err(failed)?,
                mldsa::challenge_of(&options)?,
                Some(ours),
            ))
        } else {
            serde_json::to_vec(&state)
        }
        .map_err(failed)?;
        Ok(Started { options, state })
    }

    fn response_ids(&self, response: &[u8]) -> Result<ResponseIds, WebAuthnError> {
        let response = assertion_response(response)?;
        Ok(ResponseIds {
            credential_id: response.raw_id,
            user_handle: response.response.user_handle,
        })
    }

    fn finish_authentication(
        &self,
        kind: CredentialKind,
        state: &[u8],
        response: &[u8],
        credentials: &[&[u8]],
    ) -> Result<Assertion, WebAuthnError> {
        const BAD_STATE: &str = "the sign-in state isn't valid";
        let raw = state;
        let (pending, state): (Option<PendingSignIn>, AuthenticationState) =
            match mldsa::tagged(state) {
                Some(value) => {
                    let pending = PendingSignIn::open(value, kind)?;
                    let inner = inner_state(&pending.library, BAD_STATE)?;
                    (Some(pending), inner)
                }
                None => (
                    None,
                    serde_json::from_slice(state)
                        .map_err(|_| WebAuthnError::Malformed(BAD_STATE))?,
                ),
            };
        let response = assertion_response(response)?;
        // The stored credential the answer names, and so which of the two checks it.
        let mut named_library: Option<Credential> = None;
        let mut named_ours: Option<MlDsaCredential> = None;
        for blob in credentials {
            match mldsa::tagged(blob) {
                Some(value) => {
                    if let Some(credential) = MlDsaCredential::load(value)
                        && credential.cred_id == response.raw_id
                    {
                        named_ours = Some(credential);
                    }
                }
                None => {
                    let credential = credential_of(blob)?;
                    if credential.cred_id == response.raw_id {
                        named_library = Some(credential);
                    }
                }
            }
        }
        if let Some(credential) = named_ours {
            // A state that isn't ours listed no ML-DSA credential: it can only have asked for
            // one by listing none at all.
            let pending = pending
                .or_else(|| PendingSignIn::discoverable(kind, raw))
                .ok_or_else(|| refused("a credential that wasn't asked for"))?;
            let (credential, user_verified) =
                mldsa::sign_in(self.party(), &pending, credential, &response)?;
            return Ok(Assertion {
                credential: serde_json::to_vec(&credential).map_err(failed)?,
                credential_id: credential.cred_id,
                user_verified,
            });
        }
        let mut credential = named_library
            .ok_or_else(|| WebAuthnError::Refused("an unknown credential".to_owned()))?;
        let result = self
            .core
            .authenticate_single_credential(&response, &state, &credential)
            .map_err(refused)?;
        // What a sign-in teaches about the authenticator: its counter, and a credential that
        // became backed up or backup eligible.
        if result.counter() > credential.counter {
            credential.counter = result.counter();
        }
        credential.backup_state = result.backup_state();
        if result.backup_eligible() && !credential.backup_eligible {
            credential.backup_eligible = true;
        }
        Ok(Assertion {
            credential: serde_json::to_vec(&credential).map_err(failed)?,
            credential_id: credential.cred_id,
            user_verified: result.user_verified(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_relying_party_is_the_host_and_the_origin_drops_the_path() {
        let rp = WebAuthnRp::new("https://vault.example.org:8443/vault/").expect("a relying party");
        assert_eq!(rp.rp_id(), "vault.example.org");
        assert_eq!(
            rp.app_id(),
            "https://vault.example.org:8443/vault/app-id.json"
        );
        let local = WebAuthnRp::new("http://localhost:41234").expect("localhost");
        assert_eq!(local.rp_id(), "localhost");
        assert_eq!(local.app_id(), "http://localhost:41234/app-id.json");
    }

    #[test]
    fn a_domain_that_isnt_a_web_address_is_refused() {
        for bad in [
            "",
            "vault.example.org",
            "ftp://vault.example.org",
            "file:///x",
        ] {
            assert!(WebAuthnRp::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn response_members_are_read_in_any_case() {
        let value = normalised(
            json!({
                "id": "abc",
                "type": "public-key",
                "extensions": {},
                "clientExtensionResults": {},
                "response": {"AttestationObject": "x", "clientDataJson": "y", "signature": "s"}
            })
            .to_string()
            .as_bytes(),
            true,
        )
        .expect("normalises");
        assert_eq!(value["rawId"], "abc");
        assert!(value.get("clientExtensionResults").is_none());
        assert_eq!(value["response"]["attestationObject"], "x");
        assert_eq!(value["response"]["clientDataJSON"], "y");
        assert_eq!(value["response"]["signature"], "s");
        assert!(value["response"]["userHandle"].is_null());
        assert!(value["response"].get("AttestationObject").is_none());
    }

    #[test]
    fn a_standard_spelling_wins_over_a_variant() {
        let value = normalised(
            json!({"id": "a", "response": {"clientDataJSON": "std", "clientDataJson": "alt"}})
                .to_string()
                .as_bytes(),
            false,
        )
        .expect("normalises");
        assert_eq!(value["response"]["clientDataJSON"], "std");
    }

    #[test]
    fn answers_that_are_not_answers_are_malformed() {
        for bad in ["", "[]", "{}", r#"{"response": 3}"#, "not json"] {
            assert!(
                matches!(
                    normalised(bad.as_bytes(), false),
                    Err(WebAuthnError::Malformed(_))
                ),
                "{bad:?}"
            );
        }
    }
}
