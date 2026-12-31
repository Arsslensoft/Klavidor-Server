//! ML-DSA passkeys (COSE algorithms -48, -49 and -50, RFC 9964), which `webauthn-rs-core` can't
//! read. This module checks their registrations and sign-ins; every other algorithm stays with the
//! library, and [`crate::WebAuthnRp`] decides which of the two an answer goes to.
//!
//! Everything it reads from a client is public (a public key, a signature, what was signed), so no
//! comparison here depends on a secret.
//!
//! # What is stored
//!
//! A credential is JSON that says `"kind":"mldsa"`. So does the state of a registration that
//! offers ML-DSA, and of a sign-in that lists an ML-DSA credential. The library's own credentials
//! and states have no `kind` member, so those stored before this module existed read as they always
//! did. A discoverable sign-in's state is the library's, for either kind of key.
//!
//! # The checks of WebAuthn Level 3
//!
//! Each line of this table names the tag written beside the check in the code.
//!
//! | §7.1, registering a new credential | Where |
//! |---|---|
//! | the response is an attestation response | `registration_response` in `webauthn.rs`, then `[reg-type]` |
//! | parse `clientDataJSON` | `[client-json]` |
//! | `C.type` is `webauthn.create` | `[client-type]` |
//! | `C.challenge` is the one sent | `[client-challenge]` |
//! | `C.origin` is this server's | `[client-origin]` |
//! | `C.crossOrigin` isn't true | `[client-cross-origin]` |
//! | `C.topOrigin` isn't expected: no page may frame this one | `[client-top-origin]` |
//! | hash `clientDataJSON` | `[reg-hash]` |
//! | CBOR decode the attestation object | `[reg-object]` |
//! | `rpIdHash` is the relying party id's | `[auth-rp]` |
//! | user present | `[auth-up]` |
//! | user verified, when required | `[auth-uv]` |
//! | backed up only if backup eligible | `[auth-backup]` |
//! | attested credential data is there | `[reg-at]` |
//! | nothing but the extensions follows the key | `[auth-end]` |
//! | `alg` is one of `pubKeyCredParams` | `[reg-alg]` |
//! | the key is a well-formed ML-DSA key of that level | `[reg-key]` |
//! | the attestation format is one accepted, and its statement verifies | `[reg-attestation]` |
//! | trust anchors | none: we ask for no attestation, and take `none` or self attestation |
//! | the credential id is at most 1023 bytes | `[reg-id-length]` |
//! | the credential id is the one the response names | `[reg-raw-id]` |
//! | the credential id isn't registered already | `[reg-excluded]`; across accounts, `check_room` and `store_registration` in `kemlock-app` |
//! | make the credential record | `[reg-record]` |
//! | client extension outputs | none is used by the server |
//!
//! | §7.2, verifying an authentication assertion | Where |
//! |---|---|
//! | the response is an assertion response | `assertion_response` in `webauthn.rs`, then `[sign-type]` |
//! | the credential is one of `allowCredentials` | `[sign-allowed]` |
//! | the account owns the credential, and `userHandle` is its holder's | `kemlock-app`: `sign_in.rs`, `proof.rs`, `passkey_step_up.rs` |
//! | use the stored public key of this credential | `[sign-credential]` |
//! | parse `clientDataJSON` | `[client-json]` |
//! | `C.type` is `webauthn.get` | `[client-type]` |
//! | `C.challenge`, `C.origin`, `C.crossOrigin`, `C.topOrigin` | the `[client-…]` checks |
//! | `rpIdHash` is the relying party id's (`appid` is never accepted for an ML-DSA key) | `[auth-rp]` |
//! | user present | `[auth-up]` |
//! | user verified, when required now or at registration | `[auth-uv]` |
//! | backed up only if backup eligible | `[auth-backup]` |
//! | backup eligibility only goes from false to true | `[sign-backup]` |
//! | no attested credential data, and nothing but the extensions follows | `[sign-at]`, `[auth-end]` |
//! | hash `clientDataJSON` | `[sign-hash]` |
//! | the signature verifies over `authData ‖ hash` | `[sign-signature]` |
//! | the signature counter grew | `[sign-counter]` |
//! | update the credential record | `[sign-record]` |

use kemlock_app::b64url;
use kemlock_app::passkeys::{CredentialKind, WebAuthnError};
use kemlock_crypto::{hash, mldsa};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use webauthn_rs_core::proto::{
    CollectedClientData, PublicKeyCredential, RegisterPublicKeyCredential,
};

/// The COSE algorithms offered, most preferred first: ML-DSA-87, ML-DSA-65, ML-DSA-44.
pub(crate) const ALGORITHMS: [i64; 3] = [-50, -49, -48];

/// WebAuthn's limit on a credential id, and the width of the column it is stored in.
const MAX_CREDENTIAL_ID: usize = 1023;

/// The version of [`MlDsaCredential`] this code writes and reads.
const STORED_VERSION: u8 = 1;

/// COSE key type "algorithm key pair", RFC 9964.
const COSE_KTY_AKP: i128 = 7;

// The flags byte of the authenticator data.
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

fn level(alg: i64) -> Option<mldsa::Level> {
    match alg {
        -48 => Some(mldsa::Level::MlDsa44),
        -49 => Some(mldsa::Level::MlDsa65),
        -50 => Some(mldsa::Level::MlDsa87),
        _ => None,
    }
}

fn refused(why: &str) -> WebAuthnError {
    WebAuthnError::Refused(why.to_owned())
}

/// Refuses with `why` unless `holds`.
fn require(holds: bool, why: &str) -> Result<(), WebAuthnError> {
    if holds { Ok(()) } else { Err(refused(why)) }
}

/// The relying party the answers must be for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Party<'a> {
    pub(crate) rp_id: &'a str,
    pub(crate) origin: &'a Url,
}

// ---------------------------------------------------------------------------------------------
// What is stored.

/// Bytes as base64url in JSON, as the library writes its own.
mod base64url {
    use kemlock_app::b64url;
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&b64url::encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(from)?;
        b64url::decode(&text).ok_or_else(|| D::Error::custom("not base64url"))
    }
}

/// A credential id in a list.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Id(#[serde(with = "base64url")] Vec<u8>);

/// The tag that tells our JSON from the library's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Tag {
    #[serde(rename = "mldsa")]
    MlDsa,
}

/// Which ceremony a state belongs to, so that one is never taken for the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Ceremony {
    Registration,
    Authentication,
}

/// [`CredentialKind`], as a state keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Purpose {
    Passkey,
    SecurityKey,
}

impl From<CredentialKind> for Purpose {
    fn from(kind: CredentialKind) -> Self {
        match kind {
            CredentialKind::Passkey => Purpose::Passkey,
            CredentialKind::SecurityKey => Purpose::SecurityKey,
        }
    }
}

/// JSON of ours, as against the library's, which has no `kind` member. `None` for anything that
/// isn't JSON too: the library's reader then says what is wrong with it.
pub(crate) fn tagged(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .filter(|value| value.get("kind").is_some())
}

/// A stored ML-DSA credential.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MlDsaCredential {
    kind: Tag,
    version: u8,
    #[serde(with = "base64url")]
    pub(crate) cred_id: Vec<u8>,
    alg: i64,
    #[serde(with = "base64url")]
    public_key: Vec<u8>,
    counter: u32,
    backup_eligible: bool,
    backup_state: bool,
    /// Whether the person was verified when the credential was registered.
    user_verified: bool,
    /// Whether registration required it (a passkey's did): every sign-in then does too, as the
    /// library rules for its `registration_policy`.
    uv_required: bool,
}

impl MlDsaCredential {
    /// The credential in `value`, if it is one this code can use. One that isn't is left out of
    /// the ceremony, and logged, with nothing of it or of its account.
    pub(crate) fn load(value: Value) -> Option<Self> {
        let usable = Self::usable(value);
        if usable.is_none() {
            tracing::warn!("a stored ML-DSA credential can't be used; it is left out");
        }
        usable
    }

    fn usable(value: Value) -> Option<Self> {
        let credential: MlDsaCredential = serde_json::from_value(value).ok()?;
        let level = level(credential.alg)?;
        let usable = credential.version == STORED_VERSION
            && credential.public_key.len() == level.public_key_len()
            && (1..=MAX_CREDENTIAL_ID).contains(&credential.cred_id.len());
        usable.then_some(credential)
    }
}

/// The state of a registration that offered ML-DSA.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingRegistration {
    kind: Tag,
    ceremony: Ceremony,
    purpose: Purpose,
    /// The library's state, for an answer with one of its own algorithms.
    pub(crate) library: Value,
    #[serde(with = "base64url")]
    challenge: Vec<u8>,
    uv_required: bool,
    /// Every algorithm the options offered.
    offered: Vec<i64>,
    exclude: Vec<Id>,
}

impl PendingRegistration {
    pub(crate) fn new(
        kind: CredentialKind,
        library: Value,
        challenge: Vec<u8>,
        offered: Vec<i64>,
        exclude: &[Vec<u8>],
    ) -> Self {
        PendingRegistration {
            kind: Tag::MlDsa,
            ceremony: Ceremony::Registration,
            purpose: Purpose::from(kind),
            library,
            challenge,
            uv_required: kind == CredentialKind::Passkey,
            offered,
            exclude: exclude.iter().cloned().map(Id).collect(),
        }
    }

    pub(crate) fn open(value: Value, kind: CredentialKind) -> Result<Self, WebAuthnError> {
        let malformed = || WebAuthnError::Malformed("the registration state isn't valid");
        let state: PendingRegistration = serde_json::from_value(value).map_err(|_| malformed())?;
        if state.ceremony != Ceremony::Registration {
            return Err(malformed());
        }
        require(
            state.purpose == Purpose::from(kind),
            "a state for another purpose",
        )?;
        Ok(state)
    }
}

/// The state of a sign-in that an ML-DSA credential may answer.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingSignIn {
    kind: Tag,
    ceremony: Ceremony,
    purpose: Purpose,
    /// The library's state, for an answer by one of its own credentials.
    pub(crate) library: Value,
    #[serde(with = "base64url")]
    challenge: Vec<u8>,
    uv_required: bool,
    /// The ML-DSA credentials the options listed; `None` for a discoverable sign-in, which lists
    /// no credential at all.
    allowed: Option<Vec<Id>>,
}

impl PendingSignIn {
    pub(crate) fn new(
        kind: CredentialKind,
        library: Value,
        challenge: Vec<u8>,
        allowed: Option<Vec<Vec<u8>>>,
    ) -> Self {
        PendingSignIn {
            kind: Tag::MlDsa,
            ceremony: Ceremony::Authentication,
            purpose: Purpose::from(kind),
            library,
            challenge,
            uv_required: kind == CredentialKind::Passkey,
            allowed: allowed.map(|ids| ids.into_iter().map(Id).collect()),
        }
    }

    /// A discoverable sign-in's state is the library's own.
    pub(crate) fn discoverable(kind: CredentialKind, state: &[u8]) -> Option<Self> {
        let library: Value = serde_json::from_slice(state).ok()?;
        let listed = library.get("credentials")?.as_array()?;
        if kind != CredentialKind::Passkey || !listed.is_empty() {
            return None;
        }
        let challenge = b64url::decode(library.get("challenge")?.as_str()?)?;
        Some(Self::new(kind, library, challenge, None))
    }

    pub(crate) fn open(value: Value, kind: CredentialKind) -> Result<Self, WebAuthnError> {
        let malformed = || WebAuthnError::Malformed("the sign-in state isn't valid");
        let state: PendingSignIn = serde_json::from_value(value).map_err(|_| malformed())?;
        if state.ceremony != Ceremony::Authentication {
            return Err(malformed());
        }
        require(
            state.purpose == Purpose::from(kind),
            "a state for another purpose",
        )?;
        Ok(state)
    }
}

/// The challenge of the library's options, as their JSON carries it.
pub(crate) fn challenge_of(options: &Value) -> Result<Vec<u8>, WebAuthnError> {
    options
        .get("challenge")
        .and_then(Value::as_str)
        .and_then(b64url::decode)
        .ok_or_else(|| WebAuthnError::Failed("the options have no challenge".to_owned()))
}

// ---------------------------------------------------------------------------------------------
// CBOR (RFC 8949), no more of it than a WebAuthn answer uses, read strictly: definite lengths
// only, no tags or floats, no map with the same key twice, and nothing nested or listed without
// limit.

/// How deep arrays and maps may nest. The deepest an answer goes is the extensions' `uvm`: a map
/// of arrays of arrays.
const MAX_DEPTH: usize = 6;

/// The most entries an array or a map may have.
const MAX_ITEMS: u64 = 32;

#[derive(Debug, PartialEq, Eq)]
enum Cbor<'a> {
    Int(i128),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Cbor<'a>>),
    Map(Vec<(Cbor<'a>, Cbor<'a>)>),
    /// `false`, `true` or `null`.
    Simple,
}

/// The item at the start of `input`, and what follows it.
fn cbor(input: &[u8], depth: usize) -> Option<(Cbor<'_>, &[u8])> {
    let (&first, mut rest) = input.split_first()?;
    let (major, info) = (first >> 5, first & 0x1f);
    let argument = match info {
        0..=23 => u64::from(info),
        24..=27 => {
            let (bytes, after) = rest.split_at_checked(1 << (info - 24))?;
            rest = after;
            bytes
                .iter()
                .fold(0_u64, |n, byte| (n << 8) | u64::from(*byte))
        }
        // Reserved, or an indefinite length.
        _ => return None,
    };
    match major {
        0 => Some((Cbor::Int(i128::from(argument)), rest)),
        1 => Some((Cbor::Int(-1 - i128::from(argument)), rest)),
        2 | 3 => {
            let (bytes, rest) = rest.split_at_checked(usize::try_from(argument).ok()?)?;
            let item = if major == 2 {
                Cbor::Bytes(bytes)
            } else {
                Cbor::Text(std::str::from_utf8(bytes).ok()?)
            };
            Some((item, rest))
        }
        4 => {
            if depth == 0 || argument > MAX_ITEMS {
                return None;
            }
            let mut items = Vec::new();
            for _ in 0..argument {
                let (item, after) = cbor(rest, depth - 1)?;
                items.push(item);
                rest = after;
            }
            Some((Cbor::Array(items), rest))
        }
        5 => {
            if depth == 0 || argument > MAX_ITEMS {
                return None;
            }
            let mut entries: Vec<(Cbor<'_>, Cbor<'_>)> = Vec::new();
            for _ in 0..argument {
                let (key, after) = cbor(rest, depth - 1)?;
                let (value, after) = cbor(after, depth - 1)?;
                if !matches!(key, Cbor::Int(_) | Cbor::Text(_))
                    || entries.iter().any(|(seen, _)| *seen == key)
                {
                    return None;
                }
                entries.push((key, value));
                rest = after;
            }
            Some((Cbor::Map(entries), rest))
        }
        7 if matches!(info, 20..=22) => Some((Cbor::Simple, rest)),
        _ => None,
    }
}

/// The one item `input` is, with nothing after it.
fn whole(input: &[u8]) -> Option<Cbor<'_>> {
    match cbor(input, MAX_DEPTH)? {
        (item, []) => Some(item),
        _ => None,
    }
}

/// Takes the value under `key` out of a map's entries.
fn take<'a>(entries: &mut Vec<(Cbor<'a>, Cbor<'a>)>, key: &Cbor<'_>) -> Option<Cbor<'a>> {
    let at = entries.iter().position(|(k, _)| k == key)?;
    Some(entries.swap_remove(at).1)
}

/// An attestation object.
struct Attestation<'a> {
    format: &'a str,
    statement: Vec<(Cbor<'a>, Cbor<'a>)>,
    auth_data: &'a [u8],
}

/// A map of exactly `fmt`, `attStmt` and `authData`, and nothing after it.
fn attestation_object(bytes: &[u8]) -> Option<Attestation<'_>> {
    let Cbor::Map(mut entries) = whole(bytes)? else {
        return None;
    };
    if entries.len() != 3 {
        return None;
    }
    let Cbor::Text(format) = take(&mut entries, &Cbor::Text("fmt"))? else {
        return None;
    };
    let Cbor::Map(statement) = take(&mut entries, &Cbor::Text("attStmt"))? else {
        return None;
    };
    let Cbor::Bytes(auth_data) = take(&mut entries, &Cbor::Text("authData"))? else {
        return None;
    };
    Some(Attestation {
        format,
        statement,
        auth_data,
    })
}

/// Authenticator data: its flags, counter, and what follows the 37 bytes every one has.
struct AuthData<'a> {
    rp_id_hash: &'a [u8; 32],
    flags: u8,
    counter: u32,
    rest: &'a [u8],
}

fn auth_data(bytes: &[u8]) -> Option<AuthData<'_>> {
    let (rp_id_hash, rest) = bytes.split_first_chunk::<32>()?;
    let (&flags, rest) = rest.split_first()?;
    let (counter, rest) = rest.split_first_chunk::<4>()?;
    Some(AuthData {
        rp_id_hash,
        flags,
        counter: u32::from_be_bytes(*counter),
        rest,
    })
}

/// Attested credential data: the credential id, its COSE key, and what follows.
struct Attested<'a> {
    credential_id: &'a [u8],
    key: Cbor<'a>,
    rest: &'a [u8],
}

fn attested(bytes: &[u8]) -> Option<Attested<'_>> {
    let (_aaguid, rest) = bytes.split_first_chunk::<16>()?;
    let (length, rest) = rest.split_first_chunk::<2>()?;
    let (credential_id, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    let (key, rest) = cbor(rest, MAX_DEPTH)?;
    Some(Attested {
        credential_id,
        key,
        rest,
    })
}

// ---------------------------------------------------------------------------------------------
// Checks both ceremonies make.

/// The client data: what the browser says it was asked, and by which page.
fn check_client_data(
    party: Party<'_>,
    bytes: &[u8],
    ceremony: &str,
    challenge: &[u8],
) -> Result<(), WebAuthnError> {
    // [client-json] The library's type, so both paths read the same client data.
    let data: CollectedClientData = serde_json::from_slice(bytes)
        .map_err(|_| WebAuthnError::Malformed("the client data isn't valid"))?;
    // [client-type]
    require(data.type_ == ceremony, "another type of client data")?;
    // [client-challenge]
    require(
        data.challenge.as_slice() == challenge,
        "an answer to another challenge",
    )?;
    // [client-origin] Scheme, host and port, with no subdomain and no other port.
    require(
        data.origin.scheme() == party.origin.scheme()
            && data.origin.origin() == party.origin.origin(),
        "another origin",
    )?;
    // [client-cross-origin]
    require(data.cross_origin != Some(true), "a cross-origin credential")?;
    // [client-top-origin]
    require(
        !data.unknown_keys.contains_key("topOrigin"),
        "a framed page",
    )
}

/// The checks of the authenticator data that registration and sign-in share.
fn check_auth_data(
    party: Party<'_>,
    data: &AuthData<'_>,
    uv_required: bool,
) -> Result<(), WebAuthnError> {
    // [auth-rp]
    require(
        *data.rp_id_hash == hash::sha256(party.rp_id.as_bytes()),
        "another relying party",
    )?;
    // [auth-up]
    require(data.flags & FLAG_UP != 0, "the user wasn't present")?;
    // [auth-uv]
    require(
        !uv_required || data.flags & FLAG_UV != 0,
        "the user wasn't verified",
    )?;
    // [auth-backup]
    require(
        data.flags & FLAG_BS == 0 || data.flags & FLAG_BE != 0,
        "backed up but not backup eligible",
    )
}

/// [auth-end] With the ED flag, one CBOR map and then the end; without it, the end.
fn check_end(flags: u8, rest: &[u8]) -> Result<(), WebAuthnError> {
    let ends = if flags & FLAG_ED == 0 {
        rest.is_empty()
    } else {
        matches!(whole(rest), Some(Cbor::Map(_)))
    };
    if ends {
        Ok(())
    } else {
        Err(WebAuthnError::Malformed(
            "the authenticator data has the wrong end",
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// Registration.

/// Whether a registration answer carries a key that says it is ML-DSA: this module then checks it,
/// all of it. Anything else, what doesn't parse too, goes to the library, which can't read an
/// ML-DSA key and so never accepts one.
pub(crate) fn claims_mldsa(response: &RegisterPublicKeyCredential) -> bool {
    fn algorithm(object: &[u8]) -> Option<i64> {
        let object = attestation_object(object)?;
        let data = auth_data(object.auth_data)?;
        if data.flags & FLAG_AT == 0 {
            return None;
        }
        let Cbor::Map(mut key) = attested(data.rest)?.key else {
            return None;
        };
        let Cbor::Int(alg) = take(&mut key, &Cbor::Int(3))? else {
            return None;
        };
        i64::try_from(alg).ok()
    }
    algorithm(&response.response.attestation_object)
        .and_then(level)
        .is_some()
}

/// An ML-DSA COSE key: exactly `{1: 7, 3: alg, -1: public key}`.
fn akp_key(key: Cbor<'_>) -> Option<(i64, &[u8])> {
    let Cbor::Map(mut entries) = key else {
        return None;
    };
    if entries.len() != 3 || take(&mut entries, &Cbor::Int(1))? != Cbor::Int(COSE_KTY_AKP) {
        return None;
    }
    let Cbor::Int(alg) = take(&mut entries, &Cbor::Int(3))? else {
        return None;
    };
    let Cbor::Bytes(public_key) = take(&mut entries, &Cbor::Int(-1))? else {
        return None;
    };
    Some((i64::try_from(alg).ok()?, public_key))
}

/// Checks a registration answer with an ML-DSA key, and makes the credential to store.
pub(crate) fn register(
    party: Party<'_>,
    state: &PendingRegistration,
    response: &RegisterPublicKeyCredential,
) -> Result<MlDsaCredential, WebAuthnError> {
    let malformed = WebAuthnError::Malformed;
    // [reg-type]
    require(
        response.type_ == "public-key",
        "not a public key credential",
    )?;
    let client_data = &response.response.client_data_json;
    check_client_data(party, client_data, "webauthn.create", &state.challenge)?;
    // [reg-hash]
    let client_hash = hash::sha256(client_data);

    // [reg-object]
    let object = attestation_object(&response.response.attestation_object)
        .ok_or(malformed("the attestation object isn't valid"))?;
    let data =
        auth_data(object.auth_data).ok_or(malformed("the authenticator data is too short"))?;
    check_auth_data(party, &data, state.uv_required)?;

    // [reg-at]
    require(data.flags & FLAG_AT != 0, "no attested credential data")?;
    let attested =
        attested(data.rest).ok_or(malformed("the attested credential data isn't valid"))?;
    check_end(data.flags, attested.rest)?;

    // [reg-id-length]
    require(
        (1..=MAX_CREDENTIAL_ID).contains(&attested.credential_id.len()),
        "a credential id of a wrong length",
    )?;
    // [reg-raw-id]
    require(
        response.raw_id.as_slice() == attested.credential_id,
        "the response names another credential",
    )?;
    // [reg-excluded]
    let excluded = state
        .exclude
        .iter()
        .any(|id| id.0 == attested.credential_id);
    require(!excluded, "a credential that is excluded")?;

    // [reg-key]
    let (alg, public_key) =
        akp_key(attested.key).ok_or(malformed("the ML-DSA public key isn't valid"))?;
    // [reg-alg]
    require(
        state.offered.contains(&alg),
        "an algorithm that wasn't offered",
    )?;
    let level = level(alg).ok_or_else(|| refused("not an ML-DSA algorithm"))?;
    require(
        public_key.len() == level.public_key_len(),
        "a public key of a wrong length",
    )?;

    // [reg-attestation] `none` with an empty statement, or `packed` self attestation: a signature
    // by the new key itself. A certificate chain is neither asked for nor taken.
    let mut statement = object.statement;
    match object.format {
        "none" => require(statement.is_empty(), "a none attestation with a statement")?,
        "packed" => {
            require(statement.len() == 2, "not a self attestation")?;
            require(
                take(&mut statement, &Cbor::Text("alg")) == Some(Cbor::Int(i128::from(alg))),
                "a self attestation by another algorithm",
            )?;
            let Some(Cbor::Bytes(signature)) = take(&mut statement, &Cbor::Text("sig")) else {
                return Err(malformed("the attestation has no signature"));
            };
            let signed = [object.auth_data, &client_hash].concat();
            mldsa::verify(level, public_key, &signed, signature)
                .map_err(|_| refused("the attestation signature doesn't verify"))?;
        }
        _ => return Err(refused("an attestation format that isn't accepted")),
    }

    // [reg-record]
    Ok(MlDsaCredential {
        kind: Tag::MlDsa,
        version: STORED_VERSION,
        cred_id: attested.credential_id.to_vec(),
        alg,
        public_key: public_key.to_vec(),
        counter: data.counter,
        backup_eligible: data.flags & FLAG_BE != 0,
        backup_state: data.flags & FLAG_BS != 0,
        user_verified: data.flags & FLAG_UV != 0,
        uv_required: state.uv_required,
    })
}

// ---------------------------------------------------------------------------------------------
// Sign-in.

/// Checks a sign-in answer against the ML-DSA credential it names. Returns the credential as it is
/// after this sign-in, and whether the person was verified.
pub(crate) fn sign_in(
    party: Party<'_>,
    state: &PendingSignIn,
    mut credential: MlDsaCredential,
    response: &PublicKeyCredential,
) -> Result<(MlDsaCredential, bool), WebAuthnError> {
    let malformed = WebAuthnError::Malformed;
    // [sign-type]
    require(
        response.type_ == "public-key",
        "not a public key credential",
    )?;
    // [sign-credential]
    require(
        response.raw_id == credential.cred_id,
        "an unknown credential",
    )?;
    // [sign-allowed]
    if let Some(allowed) = &state.allowed {
        require(
            allowed.iter().any(|id| id.0 == credential.cred_id),
            "a credential that wasn't asked for",
        )?;
    }
    let client_data = &response.response.client_data_json;
    check_client_data(party, client_data, "webauthn.get", &state.challenge)?;

    let auth_data_bytes = &response.response.authenticator_data;
    let data =
        auth_data(auth_data_bytes).ok_or(malformed("the authenticator data is too short"))?;
    check_auth_data(party, &data, state.uv_required || credential.uv_required)?;
    // [sign-backup]
    require(
        !credential.backup_eligible || data.flags & FLAG_BE != 0,
        "backup eligibility was taken back",
    )?;
    // [sign-at]
    require(
        data.flags & FLAG_AT == 0,
        "attested credential data at a sign-in",
    )?;
    check_end(data.flags, data.rest)?;

    // [sign-hash]
    let signed = [auth_data_bytes.as_slice(), &hash::sha256(client_data)].concat();
    // [sign-signature] The length too must be exactly the level's.
    let level = level(credential.alg).ok_or_else(|| refused("not an ML-DSA algorithm"))?;
    mldsa::verify(
        level,
        &credential.public_key,
        &signed,
        &response.response.signature,
    )
    .map_err(|_| refused("the signature doesn't verify"))?;

    // [sign-counter] An authenticator that counts must have counted on.
    require(
        (data.counter == 0 && credential.counter == 0) || data.counter > credential.counter,
        "the signature counter didn't grow",
    )?;

    // [sign-record]
    credential.counter = data.counter;
    credential.backup_eligible = data.flags & FLAG_BE != 0;
    credential.backup_state = data.flags & FLAG_BS != 0;
    Ok((credential, data.flags & FLAG_UV != 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_reads_what_an_answer_uses() {
        assert_eq!(whole(&[0x17]), Some(Cbor::Int(23)));
        assert_eq!(whole(&[0x38, 0x31]), Some(Cbor::Int(-50)));
        assert_eq!(whole(&[0x19, 0x01, 0x00]), Some(Cbor::Int(256)));
        assert_eq!(whole(&[0x42, 1, 2]), Some(Cbor::Bytes(&[1, 2])));
        assert_eq!(whole(&[0x62, b'h', b'i']), Some(Cbor::Text("hi")));
        assert_eq!(whole(&[0x81, 0xf5]), Some(Cbor::Array(vec![Cbor::Simple])));
        assert_eq!(
            whole(&[0xa1, 0x01, 0x07]),
            Some(Cbor::Map(vec![(Cbor::Int(1), Cbor::Int(7))]))
        );
    }

    #[test]
    fn cbor_refuses_what_it_should() {
        for bad in [
            &[][..],
            // Cut short.
            &[0x19, 0x01],
            &[0x42, 1],
            &[0x81],
            &[0xa1, 0x01],
            // Trailing bytes.
            &[0x00, 0x00],
            // Indefinite lengths, and a break.
            &[0x5f, 0x41, 1, 0xff],
            &[0x9f, 0xff],
            &[0xbf, 0xff],
            &[0xff],
            // A tag, a float, another simple value.
            &[0xc0, 0x00],
            &[0xf9, 0x3c, 0x00],
            &[0xf7],
            // The same key twice, however it is written.
            &[0xa2, 0x01, 0x07, 0x01, 0x07],
            &[0xa2, 0x01, 0x07, 0x18, 0x01, 0x07],
            // A key that is neither a number nor text.
            &[0xa1, 0x80, 0x00],
            // Lengths past the end, and more entries than any answer has.
            &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x98, 0x21],
            // Text that isn't UTF-8.
            &[0x61, 0xff],
        ] {
            assert_eq!(whole(bad), None, "{bad:02x?}");
        }
    }

    #[test]
    fn cbor_stops_at_a_depth() {
        let mut nested = vec![0x81; MAX_DEPTH];
        nested.push(0x00);
        assert!(whole(&nested).is_some());
        nested.insert(0, 0x81);
        assert_eq!(whole(&nested), None);
        // However deep: no recursion past the limit.
        assert_eq!(whole(&vec![0x81; 100_000]), None);
    }

    #[test]
    fn a_stored_credential_of_another_version_or_shape_is_not_used() {
        let good = serde_json::json!({
            "kind": "mldsa",
            "version": 1,
            "cred_id": "AAAA",
            "alg": -48,
            "public_key": b64url::encode(&[0; 1312]),
            "counter": 0,
            "backup_eligible": false,
            "backup_state": false,
            "user_verified": true,
            "uv_required": true,
        });
        assert!(MlDsaCredential::load(good.clone()).is_some());
        for (member, value) in [
            ("kind", serde_json::json!("other")),
            ("version", serde_json::json!(2)),
            ("alg", serde_json::json!(-7)),
            // Another level's length.
            ("alg", serde_json::json!(-49)),
            ("cred_id", serde_json::json!("")),
            ("public_key", serde_json::json!("not base64url!")),
            ("extra", serde_json::json!(true)),
        ] {
            let mut bad = good.clone();
            bad[member] = value;
            assert!(MlDsaCredential::load(bad).is_none(), "{member}");
        }
    }
}
