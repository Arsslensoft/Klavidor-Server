//! Access tokens: compact JWS with an HMAC-SHA-512 tag (`alg: HS512`). Only this server checks
//! them, so no public key is needed, and a quantum computer that could forge a signature from one
//! has nothing to work from. The key is derived from `server.key` (`kemlock-server`'s
//! `keys::access_token_key`), so every replica agrees on it.
//!
//! The claims are `sub` (account), `did` (device), `sid` (security stamp), `adm`, `atm` (time of
//! the sign-in), `fam` (the session's refresh-token family), `iat`, `exp` and `cnf.jkt`, the
//! thumbprint of the device's DPoP key (RFC 9449 section 6). Tokens are checked
//! for their tag and expiry here; whether `cnf.jkt` is the proof's key and whether the stamp is
//! still the account's is `kemlock_app::Authenticate`'s job.

use kemlock_app::b64url;
use kemlock_app::ports::{AccessClaims, CryptoError, TokenSigner, Zeroizing};
use kemlock_crypto::hash;
use kemlock_domain::{DeviceId, UserId};
use serde_json::{Value, json};
use std::fmt;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// The JWS protected header of every access token.
const HEADER: &str = r#"{"alg":"HS512","typ":"at+jwt"}"#;
/// How far in the future an `iat` may be before the token is refused.
const IAT_LEEWAY_SECS: i64 = 60;

/// Makes and checks access tokens. Cheap to clone.
#[derive(Clone)]
pub struct JwsTokenSigner {
    key: Arc<Zeroizing<[u8; 64]>>,
}

impl fmt::Debug for JwsTokenSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwsTokenSigner").finish_non_exhaustive()
    }
}

impl JwsTokenSigner {
    pub fn new(key: Zeroizing<[u8; 64]>) -> Self {
        JwsTokenSigner { key: Arc::new(key) }
    }

    fn tag(&self, signing_input: &str) -> [u8; 64] {
        hash::hmac_sha512(self.key.as_slice(), signing_input.as_bytes())
    }
}

fn claim_uuid(claims: &Value, name: &str) -> Result<Uuid, CryptoError> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(CryptoError::Invalid)
}

fn claim_time(claims: &Value, name: &str) -> Result<OffsetDateTime, CryptoError> {
    claims
        .get(name)
        .and_then(Value::as_i64)
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
        .ok_or(CryptoError::Invalid)
}

impl TokenSigner for JwsTokenSigner {
    fn sign(&self, claims: &AccessClaims) -> String {
        let mut payload = json!({
            "sub": claims.user.to_string(),
            "did": claims.device.to_string(),
            "sid": claims.security_stamp.to_string(),
            "adm": claims.admin,
            "atm": claims.auth_time.unix_timestamp(),
            "iat": claims.issued_at.unix_timestamp(),
            "exp": claims.expires_at.unix_timestamp(),
            "cnf": { "jkt": claims.jkt },
        });
        if let Some(family) = claims.family {
            payload["fam"] = json!(family.to_string());
        }
        let signing_input = format!(
            "{}.{}",
            b64url::encode(HEADER.as_bytes()),
            b64url::encode(payload.to_string().as_bytes())
        );
        let tag = self.tag(&signing_input);
        format!("{signing_input}.{}", b64url::encode(&tag))
    }

    fn verify(&self, token: &str, now: OffsetDateTime) -> Result<AccessClaims, CryptoError> {
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(CryptoError::Invalid);
        };
        // Only the header this server writes: no `alg` games.
        if b64url::decode(h).as_deref() != Some(HEADER.as_bytes()) {
            return Err(CryptoError::Invalid);
        }
        let tag = b64url::decode(s).ok_or(CryptoError::Invalid)?;
        if !hash::ct_eq(&self.tag(&format!("{h}.{p}")), &tag) {
            return Err(CryptoError::Invalid);
        }

        let payload = b64url::decode(p).ok_or(CryptoError::Invalid)?;
        let claims: Value = serde_json::from_slice(&payload).map_err(|_| CryptoError::Invalid)?;
        let issued_at = claim_time(&claims, "iat")?;
        let auth_time = claim_time(&claims, "atm")?;
        let expires_at = claim_time(&claims, "exp")?;
        if expires_at <= now || issued_at.unix_timestamp() > now.unix_timestamp() + IAT_LEEWAY_SECS
        {
            return Err(CryptoError::Invalid);
        }
        let jkt = claims
            .get("cnf")
            .and_then(|c| c.get("jkt"))
            .and_then(Value::as_str)
            .ok_or(CryptoError::Invalid)?
            .to_owned();
        // A token issued before tokens named their session has no `fam`.
        let family = match claims.get("fam") {
            Some(_) => Some(claim_uuid(&claims, "fam")?),
            None => None,
        };
        Ok(AccessClaims {
            user: UserId(claim_uuid(&claims, "sub")?),
            device: DeviceId(claim_uuid(&claims, "did")?),
            jkt,
            security_stamp: claim_uuid(&claims, "sid")?,
            admin: claims
                .get("adm")
                .and_then(Value::as_bool)
                .ok_or(CryptoError::Invalid)?,
            auth_time,
            family,
            issued_at,
            expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_crypto::ed25519::SigningKey;
    use time::Duration;

    fn signer() -> JwsTokenSigner {
        JwsTokenSigner::new(Zeroizing::new([1u8; 64]))
    }

    fn claims(now: OffsetDateTime) -> AccessClaims {
        AccessClaims {
            user: UserId::random(),
            device: DeviceId::random(),
            jkt: "thumbprint".to_owned(),
            security_stamp: Uuid::from_u128(5),
            admin: true,
            auth_time: now - Duration::minutes(40),
            family: Some(Uuid::from_u128(9)),
            issued_at: now,
            expires_at: now + Duration::minutes(10),
        }
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time")
    }

    #[test]
    fn a_token_round_trips() {
        let c = claims(now());
        let token = signer().sign(&c);
        assert_eq!(token.split('.').count(), 3);
        assert_eq!(signer().verify(&token, now()), Ok(c));
    }

    #[test]
    fn a_token_that_names_no_session_still_verifies() {
        let c = AccessClaims {
            family: None,
            ..claims(now())
        };
        let token = signer().sign(&c);
        assert_eq!(signer().verify(&token, now()), Ok(c));
    }

    #[test]
    fn the_header_is_hs512() {
        let token = signer().sign(&claims(now()));
        let header = b64url::decode(token.split('.').next().expect("a header")).expect("b64");
        assert_eq!(header, HEADER.as_bytes());
    }

    #[test]
    fn an_expired_token_is_refused() {
        let token = signer().sign(&claims(now()));
        assert!(
            signer()
                .verify(&token, now() + Duration::minutes(9))
                .is_ok()
        );
        assert_eq!(
            signer().verify(&token, now() + Duration::minutes(10)),
            Err(CryptoError::Invalid)
        );
    }

    #[test]
    fn a_token_from_the_future_is_refused() {
        let token = signer().sign(&claims(now() + Duration::minutes(5)));
        assert_eq!(signer().verify(&token, now()), Err(CryptoError::Invalid));
    }

    #[test]
    fn another_key_refuses_it() {
        let token = signer().sign(&claims(now()));
        let other = JwsTokenSigner::new(Zeroizing::new([2u8; 64]));
        assert_eq!(other.verify(&token, now()), Err(CryptoError::Invalid));
    }

    #[test]
    fn an_ed25519_token_is_refused() {
        // What the server wrote before: the same claims, signed with its Ed25519 key.
        let token = signer().sign(&claims(now()));
        let payload = token.split('.').nth(1).expect("a payload");
        let header = b64url::encode(br#"{"alg":"EdDSA","typ":"at+jwt"}"#);
        let signing_input = format!("{header}.{payload}");
        let signature = SigningKey::from_seed(&[1u8; 32]).sign(signing_input.as_bytes());
        let old = format!("{signing_input}.{}", b64url::encode(&signature));
        assert_eq!(signer().verify(&old, now()), Err(CryptoError::Invalid));
    }

    #[test]
    fn alg_none_is_refused() {
        let token = signer().sign(&claims(now()));
        let payload = token.split('.').nth(1).expect("a payload");
        let header = b64url::encode(br#"{"alg":"none","typ":"at+jwt"}"#);
        for bad in [
            format!("{header}.{payload}."),
            format!("{header}.{payload}"),
        ] {
            assert_eq!(
                signer().verify(&bad, now()),
                Err(CryptoError::Invalid),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_changed_claim_is_refused() {
        let c = claims(now());
        let token = signer().sign(&c);
        let mut parts: Vec<&str> = token.split('.').collect();
        let forged_claims = AccessClaims {
            admin: !c.admin,
            ..c
        };
        let forged = signer().sign(&forged_claims);
        let forged_payload = forged.split('.').nth(1).expect("a payload");
        parts[1] = forged_payload;
        assert_eq!(
            signer().verify(&parts.join("."), now()),
            Err(CryptoError::Invalid)
        );
    }

    #[test]
    fn other_headers_and_garbage_are_refused() {
        let s = signer();
        let token = s.sign(&claims(now()));
        let rest = token.split_once('.').expect("a dot").1;
        let other_header = b64url::encode(br#"{"alg":"HS256","typ":"at+jwt"}"#);
        let cut = &token[..token.len() - 2];
        for bad in [
            String::new(),
            "a.b".to_owned(),
            "a.b.c.d".to_owned(),
            format!("{other_header}.{rest}"),
            cut.to_owned(),
        ] {
            assert_eq!(s.verify(&bad, now()), Err(CryptoError::Invalid), "{bad}");
        }
    }

    #[test]
    fn the_token_carries_the_dpop_confirmation_claim() {
        let token = signer().sign(&claims(now()));
        let payload = b64url::decode(token.split('.').nth(1).expect("a payload")).expect("b64");
        let json: Value = serde_json::from_slice(&payload).expect("json");
        assert_eq!(json["cnf"]["jkt"], "thumbprint");
        assert_eq!(json["adm"], true);
    }
}
