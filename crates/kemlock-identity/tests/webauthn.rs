//! The WebAuthn relying party against a software authenticator: real registrations and sign-ins,
//! with real attestation and signature checks. The ML-DSA half, at the end, has its own
//! authenticator, whose answers a test can spoil one part at a time.

use kemlock_app::b64url;
use kemlock_app::passkeys::{
    CredentialKind, NewCredential, RegistrationStart, Started, WebAuthn, WebAuthnError,
};
use kemlock_crypto::{hash, rand};
use kemlock_identity::WebAuthnRp;
use kemlock_identity::authenticator::SoftwareAuthenticator;
use ml_dsa::{Keypair as _, MlDsa44, MlDsa65, MlDsa87, Seed, Signature, Signer as _, SigningKey};
use serde_json::{Value, json};

const DOMAIN: &str = "https://kemlock.test";
const HANDLE: [u8; 16] = [7; 16];

fn rp() -> WebAuthnRp {
    WebAuthnRp::new(DOMAIN).expect("a relying party")
}

fn authenticator() -> SoftwareAuthenticator {
    SoftwareAuthenticator::new("kemlock.test", DOMAIN)
}

fn start(rp: &WebAuthnRp, kind: CredentialKind, exclude: &[Vec<u8>]) -> Started {
    rp.start_registration(&RegistrationStart {
        kind,
        user_handle: &HANDLE,
        user_name: "sam@example.org",
        display_name: "Sam",
        exclude,
    })
    .expect("creation options")
}

fn bytes(answer: &Value) -> Vec<u8> {
    answer.to_string().into_bytes()
}

fn register(
    rp: &WebAuthnRp,
    kind: CredentialKind,
    authenticator: &mut SoftwareAuthenticator,
) -> NewCredential {
    let started = start(rp, kind, &[]);
    let answer = authenticator.create(&started.options);
    rp.finish_registration(kind, &started.state, &bytes(&answer))
        .expect("the registration is accepted")
}

fn is_refused<T>(result: Result<T, WebAuthnError>) -> bool {
    matches!(result, Err(WebAuthnError::Refused(_)))
}

/// What an answer was turned down with.
fn why<T>(result: Result<T, WebAuthnError>) -> String {
    match result {
        Ok(_) => "accepted".to_owned(),
        Err(WebAuthnError::Refused(why)) => why,
        Err(WebAuthnError::Malformed(why)) => why.to_owned(),
        Err(other) => other.to_string(),
    }
}

fn sorted_keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

// ---------------------------------------------------------------------------------------------
// Passkeys.

#[test]
fn a_passkey_registration_asks_for_a_discoverable_credential_with_user_verification() {
    let rp = rp();
    let started = start(&rp, CredentialKind::Passkey, &[]);
    let options = &started.options;
    assert_eq!(options["rp"]["id"], "kemlock.test");
    assert_eq!(options["user"]["id"], b64url::encode(&HANDLE));
    assert_eq!(options["user"]["name"], "sam@example.org");
    assert_eq!(options["user"]["displayName"], "Sam");
    assert_eq!(options["attestation"], "none");
    assert_eq!(options["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(
        options["authenticatorSelection"]["userVerification"],
        "required"
    );
    // webauthn-rs's secure algorithms, most preferred first: ES384, RS256, then ES256, which
    // stays for authenticators that only support it. Listed in full so a change shows up here.
    let algs: Vec<_> = options["pubKeyCredParams"]
        .as_array()
        .expect("pubKeyCredParams is a list")
        .iter()
        .map(|param| param["alg"].as_i64())
        .collect();
    assert_eq!(algs, [Some(-35), Some(-257), Some(-7)]);
    assert_eq!(options["challenge"].as_str().map(str::len), Some(43));
    assert_eq!(options["timeout"], 60_000);
}

#[test]
fn a_passkey_registers_and_signs_in_with_the_counter_kept() {
    let rp = rp();
    let mut authenticator = authenticator();
    let made = register(&rp, CredentialKind::Passkey, &mut authenticator);
    assert_eq!(made.credential_id, authenticator.credential_id());

    let started = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("request options");
    assert_eq!(started.options["allowCredentials"], json!([]));
    assert_eq!(started.options["userVerification"], "required");
    assert_eq!(started.options["rpId"], "kemlock.test");
    assert!(started.options.get("extensions").is_none());

    let answer = bytes(&authenticator.get(&started.options));
    let ids = rp.response_ids(&answer).expect("the ids");
    assert_eq!(ids.credential_id, made.credential_id);
    assert_eq!(ids.user_handle, Some(HANDLE.to_vec()));

    let assertion = rp
        .finish_authentication(
            CredentialKind::Passkey,
            &started.state,
            &answer,
            &[made.credential.as_slice()],
        )
        .expect("the sign-in is accepted");
    assert!(assertion.user_verified);
    assert_eq!(assertion.credential_id, made.credential_id);
    let stored: Value = serde_json::from_slice(&assertion.credential).expect("a credential");
    assert_eq!(stored["counter"], 1);
}

#[test]
fn a_counter_that_did_not_grow_and_a_replayed_answer_are_refused() {
    let rp = rp();
    let mut authenticator = authenticator();
    let made = register(&rp, CredentialKind::Passkey, &mut authenticator);
    let first = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");
    let answer = bytes(&authenticator.get(&first.options));
    let signed = rp
        .finish_authentication(
            CredentialKind::Passkey,
            &first.state,
            &answer,
            &[made.credential.as_slice()],
        )
        .expect("the first sign-in");

    // The same answer to a new challenge.
    let second = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::Passkey,
        &second.state,
        &answer,
        &[signed.credential.as_slice()],
    )));

    // A cloned authenticator that starts again from 0 makes counter 1, which is not above 1.
    authenticator.set_counter(0);
    let cloned = bytes(&authenticator.get(&second.options));
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::Passkey,
        &second.state,
        &cloned,
        &[signed.credential.as_slice()],
    )));

    authenticator.set_counter(9);
    let moved_on = bytes(&authenticator.get(&second.options));
    let stored = rp
        .finish_authentication(
            CredentialKind::Passkey,
            &second.state,
            &moved_on,
            &[signed.credential.as_slice()],
        )
        .expect("a counter that grew");
    let stored: Value = serde_json::from_slice(&stored.credential).expect("a credential");
    assert_eq!(stored["counter"], 10);
}

#[test]
fn registrations_from_another_origin_or_relying_party_or_challenge_are_refused() {
    let rp = rp();
    let started = start(&rp, CredentialKind::Passkey, &[]);

    let mut elsewhere = authenticator();
    elsewhere.set_origin("https://evil.test");
    let answer = bytes(&elsewhere.create(&started.options));
    assert!(is_refused(rp.finish_registration(
        CredentialKind::Passkey,
        &started.state,
        &answer
    )));

    let mut another_port = authenticator();
    another_port.set_origin("https://kemlock.test:9999");
    let answer = bytes(&another_port.create(&started.options));
    assert!(is_refused(rp.finish_registration(
        CredentialKind::Passkey,
        &started.state,
        &answer
    )));

    let mut another_rp = SoftwareAuthenticator::new("evil.test", DOMAIN);
    let answer = bytes(&another_rp.create(&started.options));
    assert!(is_refused(rp.finish_registration(
        CredentialKind::Passkey,
        &started.state,
        &answer
    )));

    // An answer to another challenge.
    let other = start(&rp, CredentialKind::Passkey, &[]);
    let mut honest = authenticator();
    let answer = bytes(&honest.create(&other.options));
    assert!(is_refused(rp.finish_registration(
        CredentialKind::Passkey,
        &started.state,
        &answer
    )));
}

#[test]
fn sign_ins_from_another_origin_or_for_another_challenge_or_credential_are_refused() {
    let rp = rp();
    let mut authenticator = authenticator();
    let made = register(&rp, CredentialKind::Passkey, &mut authenticator);
    let started = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");
    let stored = [made.credential.as_slice()];

    authenticator.set_origin("https://evil.test");
    let answer = bytes(&authenticator.get(&started.options));
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::Passkey,
        &started.state,
        &answer,
        &stored
    )));

    authenticator.set_origin(DOMAIN);
    let other = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");
    let answer = bytes(&authenticator.get(&other.options));
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::Passkey,
        &started.state,
        &answer,
        &stored
    )));

    // A credential the caller didn't list.
    let answer = bytes(&authenticator.get(&started.options));
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::Passkey,
        &started.state,
        &answer,
        &[]
    )));

    // A signature by another key under the same credential id.
    let mut forger = SoftwareAuthenticator::new("kemlock.test", DOMAIN);
    forger.create(&start(&rp, CredentialKind::Passkey, &[]).options);
    let mut forged = forger.get(&started.options);
    forged["id"] = json!(b64url::encode(&made.credential_id));
    forged["rawId"] = forged["id"].clone();
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::Passkey,
        &started.state,
        &bytes(&forged),
        &stored
    )));
}

#[test]
fn a_passkey_needs_user_verification_at_registration_and_at_sign_in() {
    let rp = rp();
    let started = start(&rp, CredentialKind::Passkey, &[]);
    let mut careless = authenticator();
    careless.set_user_verified(false);
    let answer = bytes(&careless.create(&started.options));
    assert!(is_refused(rp.finish_registration(
        CredentialKind::Passkey,
        &started.state,
        &answer
    )));

    let mut authenticator = authenticator();
    let made = register(&rp, CredentialKind::Passkey, &mut authenticator);
    authenticator.set_user_verified(false);
    let started = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");
    let answer = bytes(&authenticator.get(&started.options));
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::Passkey,
        &started.state,
        &answer,
        &[made.credential.as_slice()]
    )));
}

#[test]
fn credentials_already_registered_are_excluded() {
    let rp = rp();
    let mut authenticator = authenticator();
    let made = register(&rp, CredentialKind::Passkey, &mut authenticator);
    let started = start(
        &rp,
        CredentialKind::Passkey,
        std::slice::from_ref(&made.credential_id),
    );
    assert_eq!(
        started.options["excludeCredentials"][0]["id"],
        b64url::encode(&made.credential_id)
    );
    // The same authenticator answering anyway is refused.
    let answer = bytes(&authenticator.create(&started.options));
    assert!(is_refused(rp.finish_registration(
        CredentialKind::Passkey,
        &started.state,
        &answer
    )));
}

// ---------------------------------------------------------------------------------------------
// Security keys.

#[test]
fn a_security_keys_challenge_has_the_expected_shape() {
    let rp = rp();
    let mut authenticator = authenticator();
    authenticator.set_user_verified(false);
    let made = register(&rp, CredentialKind::SecurityKey, &mut authenticator);

    let started = rp
        .start_authentication(CredentialKind::SecurityKey, &[made.credential.as_slice()])
        .expect("options");
    let options = &started.options;
    // The options of a security key, key for key.
    assert_eq!(
        sorted_keys(options),
        [
            "allowCredentials",
            "challenge",
            "extensions",
            "rpId",
            "timeout",
            "userVerification"
        ]
    );
    assert_eq!(
        options["extensions"],
        json!({"appid": "https://kemlock.test/app-id.json"})
    );
    assert_eq!(options["rpId"], "kemlock.test");
    assert_eq!(options["timeout"], 60_000);
    assert_eq!(options["userVerification"], "discouraged");
    assert_eq!(options["challenge"].as_str().map(str::len), Some(43));
    let allowed = &options["allowCredentials"][0];
    assert_eq!(sorted_keys(allowed), ["id", "type"]);
    assert_eq!(allowed["id"], b64url::encode(&made.credential_id));
    assert_eq!(allowed["type"], "public-key");
}

#[test]
fn a_security_key_registers_without_user_verification_and_signs_in() {
    let rp = rp();
    let mut authenticator = authenticator();
    authenticator.set_user_verified(false);
    let started = start(&rp, CredentialKind::SecurityKey, &[]);
    assert_eq!(
        started.options["authenticatorSelection"]["userVerification"],
        "discouraged"
    );
    assert_eq!(
        started.options["authenticatorSelection"]["residentKey"],
        "discouraged"
    );
    let made = rp
        .finish_registration(
            CredentialKind::SecurityKey,
            &started.state,
            &bytes(&authenticator.create(&started.options)),
        )
        .expect("no user verification is asked of a security key");

    let started = rp
        .start_authentication(CredentialKind::SecurityKey, &[made.credential.as_slice()])
        .expect("options");
    let assertion = rp
        .finish_authentication(
            CredentialKind::SecurityKey,
            &started.state,
            &bytes(&authenticator.get(&started.options)),
            &[made.credential.as_slice()],
        )
        .expect("the key's answer");
    assert!(!assertion.user_verified);
    let stored: Value = serde_json::from_slice(&assertion.credential).expect("a credential");
    assert_eq!(stored["counter"], 1);

    // A counter that did not grow is refused.
    let again = rp
        .start_authentication(
            CredentialKind::SecurityKey,
            &[assertion.credential.as_slice()],
        )
        .expect("options");
    authenticator.set_counter(0);
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::SecurityKey,
        &again.state,
        &bytes(&authenticator.get(&again.options)),
        &[assertion.credential.as_slice()],
    )));
}

#[test]
fn a_registration_state_and_a_stored_credential_are_plain_json_bytes() {
    let rp = rp();
    let mut authenticator = authenticator();
    let made = register(&rp, CredentialKind::Passkey, &mut authenticator);
    let credential: Value = serde_json::from_slice(&made.credential).expect("JSON");
    assert_eq!(credential["counter"], 0);
    assert_eq!(credential["cred_id"], b64url::encode(&made.credential_id));
    let started = start(&rp, CredentialKind::Passkey, &[]);
    assert!(serde_json::from_slice::<Value>(&started.state).is_ok());
}

// ---------------------------------------------------------------------------------------------
// Input that isn't WebAuthn.

#[test]
fn garbage_is_malformed_not_a_panic() {
    let rp = rp();
    let started = start(&rp, CredentialKind::Passkey, &[]);
    let malformed = |e: Result<_, WebAuthnError>| matches!(e, Err(WebAuthnError::Malformed(_)));

    assert!(malformed(
        rp.finish_registration(CredentialKind::Passkey, b"not a state", b"{}")
            .map(|_| ())
    ));
    assert!(malformed(
        rp.finish_registration(CredentialKind::Passkey, &started.state, b"not json")
            .map(|_| ())
    ));
    assert!(malformed(
        rp.finish_registration(CredentialKind::Passkey, &started.state, b"{\"id\":\"a\"}")
            .map(|_| ())
    ));
    assert!(malformed(rp.response_ids(b"[1, 2]").map(|_| ())));
    assert!(malformed(
        rp.start_authentication(CredentialKind::Passkey, &[b"not a credential".as_slice()])
            .map(|_| ())
    ));
    assert!(malformed(
        rp.finish_authentication(CredentialKind::Passkey, b"state", b"{}", &[])
            .map(|_| ())
    ));
}

// ---------------------------------------------------------------------------------------------
// ML-DSA (COSE -48, -49, -50), which the server checks itself.

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

const LEVELS: [i64; 3] = [-48, -49, -50];
const KINDS: [CredentialKind; 2] = [CredentialKind::Passkey, CredentialKind::SecurityKey];

/// The relying party of the release that offers ML-DSA.
fn offering() -> WebAuthnRp {
    rp().offering_mldsa()
}

/// The public key of `seed` at the level of `alg`, and its signature over `message`.
fn keyed(alg: i64, seed: [u8; 32], message: &[u8]) -> (Vec<u8>, Vec<u8>) {
    macro_rules! level {
        ($params:ty) => {{
            let key = SigningKey::<$params>::from_seed(&Seed::from(seed));
            let signature: Signature<$params> = key.try_sign(message).expect("signs");
            (
                key.verifying_key().encode().as_slice().to_vec(),
                signature.encode().as_slice().to_vec(),
            )
        }};
    }
    match alg {
        -48 => level!(MlDsa44),
        -49 => level!(MlDsa65),
        -50 => level!(MlDsa87),
        other => panic!("not an ML-DSA algorithm: {other}"),
    }
}

/// The head of a CBOR item: its major type and argument.
fn head(out: &mut Vec<u8>, major: u8, argument: usize) {
    let major = major << 5;
    if argument < 24 {
        out.push(major | u8::try_from(argument).expect("short"));
    } else if argument < 256 {
        out.push(major | 24);
        out.push(u8::try_from(argument).expect("one byte"));
    } else {
        out.push(major | 25);
        out.extend_from_slice(&u16::try_from(argument).expect("two bytes").to_be_bytes());
    }
}

fn int(out: &mut Vec<u8>, n: i64) {
    if n < 0 {
        head(out, 1, usize::try_from(-1 - n).expect("small"));
    } else {
        head(out, 0, usize::try_from(n).expect("small"));
    }
}

fn byte_string(out: &mut Vec<u8>, bytes: &[u8]) {
    head(out, 2, bytes.len());
    out.extend_from_slice(bytes);
}

fn text(out: &mut Vec<u8>, text: &str) {
    head(out, 3, text.len());
    out.extend_from_slice(text.as_bytes());
}

/// An AKP COSE key, `{1: kty, 3: alg, -1: public}`.
fn cose_key(kty: i64, alg: i64, public: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    head(&mut out, 5, 3);
    int(&mut out, 1);
    int(&mut out, kty);
    int(&mut out, 3);
    int(&mut out, alg);
    int(&mut out, -1);
    byte_string(&mut out, public);
    out
}

fn client_data(kind: &str, options: &Value) -> Value {
    json!({
        "type": kind,
        "challenge": options["challenge"],
        "origin": DOMAIN,
        "crossOrigin": false,
    })
}

struct MlDsaAuthenticator {
    alg: i64,
    seed: [u8; 32],
    credential_id: Vec<u8>,
    counter: u32,
    user_handle: Option<Value>,
}

/// The attestation statement of a registration answer.
enum Statement {
    Empty,
    /// `packed` self attestation, saying it was made with `alg`; `spoiled` breaks the signature.
    SelfSigned {
        alg: i64,
        spoiled: bool,
    },
    Raw(Vec<u8>),
}

/// A registration answer, part by part.
struct Registration {
    client_data: Value,
    rp_id: String,
    flags: u8,
    counter: u32,
    credential_id: Vec<u8>,
    raw_id: Option<Vec<u8>>,
    kind: &'static str,
    key: Vec<u8>,
    /// What follows the COSE key.
    tail: Vec<u8>,
    format: &'static str,
    statement: Statement,
    seed: [u8; 32],
    alg: i64,
}

/// A sign-in answer, part by part.
struct SignInAnswer {
    client_data: Value,
    rp_id: String,
    flags: u8,
    counter: u32,
    raw_id: Vec<u8>,
    kind: &'static str,
    /// What follows the 37 bytes of authenticator data.
    tail: Vec<u8>,
    /// Applied to the signature once it is made.
    spoil: fn(&mut Vec<u8>),
    extensions: Value,
    user_handle: Option<Value>,
    seed: [u8; 32],
    alg: i64,
}

impl MlDsaAuthenticator {
    fn new(alg: i64) -> Self {
        MlDsaAuthenticator {
            alg,
            seed: rand::bytes::<32>(),
            credential_id: rand::bytes::<32>().to_vec(),
            counter: 0,
            user_handle: None,
        }
    }

    fn registration(&mut self, options: &Value) -> Registration {
        self.user_handle = Some(options["user"]["id"].clone());
        let (public, _) = keyed(self.alg, self.seed, b"");
        Registration {
            client_data: client_data("webauthn.create", options),
            rp_id: "kemlock.test".to_owned(),
            flags: UP | UV | AT,
            counter: self.counter,
            credential_id: self.credential_id.clone(),
            raw_id: None,
            kind: "public-key",
            key: cose_key(7, self.alg, &public),
            tail: Vec::new(),
            format: "none",
            statement: Statement::Empty,
            seed: self.seed,
            alg: self.alg,
        }
    }

    fn assertion(&mut self, options: &Value) -> SignInAnswer {
        self.counter += 1;
        SignInAnswer {
            client_data: client_data("webauthn.get", options),
            rp_id: "kemlock.test".to_owned(),
            flags: UP | UV,
            counter: self.counter,
            raw_id: self.credential_id.clone(),
            kind: "public-key",
            tail: Vec::new(),
            spoil: |_| {},
            extensions: json!({}),
            user_handle: self.user_handle.clone(),
            seed: self.seed,
            alg: self.alg,
        }
    }
}

impl Registration {
    fn bytes(&self) -> Vec<u8> {
        let client_data = self.client_data.to_string().into_bytes();
        let mut auth_data = hash::sha256(self.rp_id.as_bytes()).to_vec();
        auth_data.push(self.flags);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());
        auth_data.extend_from_slice(&[0; 16]);
        auth_data.extend_from_slice(
            &u16::try_from(self.credential_id.len())
                .expect("an id of two bytes' length")
                .to_be_bytes(),
        );
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&self.key);
        auth_data.extend_from_slice(&self.tail);

        let statement = match &self.statement {
            Statement::Empty => vec![0xa0],
            Statement::SelfSigned { alg, spoiled } => {
                let mut signed = auth_data.clone();
                signed.extend_from_slice(&hash::sha256(&client_data));
                let (_, mut signature) = keyed(self.alg, self.seed, &signed);
                if *spoiled {
                    signature[0] ^= 1;
                }
                let mut out = Vec::new();
                head(&mut out, 5, 2);
                text(&mut out, "alg");
                int(&mut out, *alg);
                text(&mut out, "sig");
                byte_string(&mut out, &signature);
                out
            }
            Statement::Raw(bytes) => bytes.clone(),
        };
        let mut object = Vec::new();
        head(&mut object, 5, 3);
        text(&mut object, "fmt");
        text(&mut object, self.format);
        text(&mut object, "attStmt");
        object.extend_from_slice(&statement);
        text(&mut object, "authData");
        byte_string(&mut object, &auth_data);

        let id = b64url::encode(self.raw_id.as_ref().unwrap_or(&self.credential_id));
        bytes(&json!({
            "id": id,
            "rawId": id,
            "type": self.kind,
            "response": {
                "attestationObject": b64url::encode(&object),
                "clientDataJSON": b64url::encode(&client_data),
            },
            "clientExtensionResults": {},
        }))
    }
}

impl SignInAnswer {
    fn bytes(&self) -> Vec<u8> {
        let client_data = self.client_data.to_string().into_bytes();
        let mut auth_data = hash::sha256(self.rp_id.as_bytes()).to_vec();
        auth_data.push(self.flags);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());
        auth_data.extend_from_slice(&self.tail);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&hash::sha256(&client_data));
        let (_, mut signature) = keyed(self.alg, self.seed, &signed);
        (self.spoil)(&mut signature);
        let id = b64url::encode(&self.raw_id);
        bytes(&json!({
            "id": id,
            "rawId": id,
            "type": self.kind,
            "response": {
                "authenticatorData": b64url::encode(&auth_data),
                "clientDataJSON": b64url::encode(&client_data),
                "signature": b64url::encode(&signature),
                "userHandle": self.user_handle,
            },
            "clientExtensionResults": self.extensions,
        }))
    }
}

fn register_ml_dsa(
    rp: &WebAuthnRp,
    kind: CredentialKind,
    authenticator: &mut MlDsaAuthenticator,
) -> NewCredential {
    let started = start(rp, kind, &[]);
    let answer = authenticator.registration(&started.options).bytes();
    rp.finish_registration(kind, &started.state, &answer)
        .expect("the registration is accepted")
}

fn stored(credential: &[u8]) -> Value {
    serde_json::from_slice(credential).expect("a stored credential")
}

fn offered(options: &Value) -> Vec<i64> {
    options["pubKeyCredParams"]
        .as_array()
        .expect("pubKeyCredParams is a list")
        .iter()
        .filter_map(|param| param["alg"].as_i64())
        .collect()
}

/// What the library alone would have made of a state: the one inside ours.
fn library_state(state: &[u8]) -> Vec<u8> {
    let state: Value = serde_json::from_slice(state).expect("a state");
    assert_eq!(state["kind"], "mldsa");
    bytes(&state["library"])
}

#[test]
fn mldsa_is_offered_ahead_of_the_librarys_algorithms() {
    let started = start(&offering(), CredentialKind::Passkey, &[]);
    assert_eq!(offered(&started.options), [-50, -49, -48, -35, -257, -7]);
}

#[test]
fn this_release_offers_no_mldsa_and_takes_none() {
    let rp = rp();
    let started = start(&rp, CredentialKind::Passkey, &[]);
    assert_eq!(offered(&started.options), [-35, -257, -7]);
    let state: Value = serde_json::from_slice(&started.state).expect("a state");
    assert!(state.get("kind").is_none(), "the library's own state");
    for alg in LEVELS {
        let answer = MlDsaAuthenticator::new(alg)
            .registration(&started.options)
            .bytes();
        assert!(is_refused(rp.finish_registration(
            CredentialKind::Passkey,
            &started.state,
            &answer
        )));
    }
}

#[test]
fn every_level_registers_and_signs_in() {
    let rp = offering();
    for alg in LEVELS {
        for kind in KINDS {
            let mut authenticator = MlDsaAuthenticator::new(alg);
            let made = register_ml_dsa(&rp, kind, &mut authenticator);
            assert_eq!(made.credential_id, authenticator.credential_id);
            let kept = stored(&made.credential);
            assert_eq!(kept["kind"], "mldsa");
            assert_eq!(kept["version"], 1);
            assert_eq!(kept["alg"], alg);
            assert_eq!(kept["counter"], 0);
            assert_eq!(kept["cred_id"], b64url::encode(&made.credential_id));

            let credentials = [made.credential.as_slice()];
            let listed: &[&[u8]] = match kind {
                CredentialKind::Passkey => &[],
                CredentialKind::SecurityKey => &credentials,
            };
            let started = rp.start_authentication(kind, listed).expect("options");
            let answer = authenticator.assertion(&started.options).bytes();
            let assertion = rp
                .finish_authentication(kind, &started.state, &answer, &credentials)
                .expect("the sign-in is accepted");
            assert!(assertion.user_verified);
            assert_eq!(assertion.credential_id, made.credential_id);
            assert_eq!(stored(&assertion.credential)["counter"], 1);

            // The same answer again: the counter did not grow.
            assert!(is_refused(rp.finish_authentication(
                kind,
                &started.state,
                &answer,
                &[assertion.credential.as_slice()],
            )));
        }
    }
}

#[test]
fn a_stored_mldsa_credential_signs_in_on_a_server_that_offers_none() {
    let mut authenticator = MlDsaAuthenticator::new(-50);
    let made = register_ml_dsa(&offering(), CredentialKind::Passkey, &mut authenticator);
    let rp = rp();
    let started = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");
    let answer = authenticator.assertion(&started.options).bytes();
    rp.finish_authentication(
        CredentialKind::Passkey,
        &started.state,
        &answer,
        &[made.credential.as_slice()],
    )
    .expect("a server that went back still signs it in");
}

#[test]
fn a_self_attestation_is_verified() {
    let rp = offering();
    let started = start(&rp, CredentialKind::Passkey, &[]);
    for alg in LEVELS {
        let mut answer = MlDsaAuthenticator::new(alg).registration(&started.options);
        answer.format = "packed";
        answer.statement = Statement::SelfSigned {
            alg,
            spoiled: false,
        };
        rp.finish_registration(CredentialKind::Passkey, &started.state, &answer.bytes())
            .expect("a self attestation that verifies");
    }
}

#[test]
fn one_map_of_extensions_is_taken_after_the_key_and_at_sign_in() {
    let rp = offering();
    let started = start(&rp, CredentialKind::Passkey, &[]);
    let mut authenticator = MlDsaAuthenticator::new(-48);
    let mut answer = authenticator.registration(&started.options);
    answer.flags |= ED;
    answer.tail = vec![0xa1, 0x61, b'a', 0xf5];
    let made = rp
        .finish_registration(CredentialKind::Passkey, &started.state, &answer.bytes())
        .expect("a map of extensions");

    let started = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");
    let mut answer = authenticator.assertion(&started.options);
    answer.flags |= ED;
    answer.tail = vec![0xa0];
    rp.finish_authentication(
        CredentialKind::Passkey,
        &started.state,
        &answer.bytes(),
        &[made.credential.as_slice()],
    )
    .expect("an empty map of extensions");
}

/// What is wrong, what the refusal says, and the change that makes it so.
type SpoiltRegistration = (&'static str, Option<&'static str>, fn(&mut Registration));
type SpoiltSignIn = (&'static str, &'static str, fn(&mut SignInAnswer));

#[test]
fn wrong_mldsa_registrations_are_refused() {
    let spoilers: [SpoiltRegistration; 32] = [
        (
            "another challenge",
            Some("an answer to another challenge"),
            |a| {
                a.client_data["challenge"] = json!("AAAA");
            },
        ),
        ("another origin", Some("another origin"), |a| {
            a.client_data["origin"] = json!("https://evil.test");
        }),
        ("another port", Some("another origin"), |a| {
            a.client_data["origin"] = json!("https://kemlock.test:9999");
        }),
        ("cross origin", Some("a cross-origin credential"), |a| {
            a.client_data["crossOrigin"] = json!(true)
        }),
        ("a top origin", Some("a framed page"), |a| {
            a.client_data["topOrigin"] = json!("https://evil.test");
        }),
        (
            "a sign-in's client data",
            Some("another type of client data"),
            |a| {
                a.client_data["type"] = json!("webauthn.get");
            },
        ),
        (
            "another relying party",
            Some("another relying party"),
            |a| a.rp_id = "evil.test".to_owned(),
        ),
        ("no user presence", Some("the user wasn't present"), |a| {
            a.flags = UV | AT
        }),
        (
            "no user verification",
            Some("the user wasn't verified"),
            |a| a.flags = UP | AT,
        ),
        (
            "backed up but not eligible",
            Some("backed up but not backup eligible"),
            |a| a.flags |= BS,
        ),
        ("no attested credential data", None, |a| a.flags = UP | UV),
        (
            "another id in rawId",
            Some("the response names another credential"),
            |a| a.raw_id = Some(vec![9; 32]),
        ),
        (
            "another response type",
            Some("not a public key credential"),
            |a| a.kind = "password",
        ),
        (
            "an id over 1023 bytes",
            Some("a credential id of a wrong length"),
            |a| a.credential_id = vec![1; 1024],
        ),
        (
            "an empty id",
            Some("a credential id of a wrong length"),
            |a| a.credential_id = Vec::new(),
        ),
        ("an algorithm not offered", None, |a| {
            let (public, _) = keyed(a.alg, a.seed, b"");
            a.key = cose_key(7, -51, &public);
        }),
        (
            "another level's key",
            Some("a public key of a wrong length"),
            |a| {
                let (public, _) = keyed(-50, a.seed, b"");
                a.key = cose_key(7, -49, &public);
            },
        ),
        ("a short key", Some("a public key of a wrong length"), |a| {
            let (public, _) = keyed(a.alg, a.seed, b"");
            a.key = cose_key(7, a.alg, &public[1..]);
        }),
        (
            "another key type",
            Some("the ML-DSA public key isn't valid"),
            |a| {
                let (public, _) = keyed(a.alg, a.seed, b"");
                a.key = cose_key(2, a.alg, &public);
            },
        ),
        (
            "a member too many in the key",
            Some("the ML-DSA public key isn't valid"),
            |a| {
                a.key[0] = 0xa4;
                a.key.extend_from_slice(&[0x21, 0x40]);
            },
        ),
        ("the same member twice", None, |a| {
            a.key[0] = 0xa4;
            a.key.extend_from_slice(&[0x01, 0x07]);
        }),
        (
            "trailing bytes after the key",
            Some("the authenticator data has the wrong end"),
            |a| a.tail = vec![0],
        ),
        (
            "a map without the flag",
            Some("the authenticator data has the wrong end"),
            |a| a.tail = vec![0xa0],
        ),
        (
            "the flag without a map",
            Some("the authenticator data has the wrong end"),
            |a| a.flags |= ED,
        ),
        (
            "two maps",
            Some("the authenticator data has the wrong end"),
            |a| {
                a.flags |= ED;
                a.tail = vec![0xa0, 0xa0];
            },
        ),
        (
            "extensions that are no map",
            Some("the authenticator data has the wrong end"),
            |a| {
                a.flags |= ED;
                a.tail = vec![0x01];
            },
        ),
        (
            "an unknown format",
            Some("an attestation format that isn't accepted"),
            |a| a.format = "fido-u2f",
        ),
        (
            "a none attestation with a statement",
            Some("a none attestation with a statement"),
            |a| {
                a.statement = Statement::Raw(vec![0xa1, 0x61, b'a', 0x01]);
            },
        ),
        (
            "a packed attestation with no statement",
            Some("not a self attestation"),
            |a| {
                a.format = "packed";
            },
        ),
        (
            "a self attestation that doesn't verify",
            Some("the attestation signature doesn't verify"),
            |a| {
                a.format = "packed";
                a.statement = Statement::SelfSigned {
                    alg: a.alg,
                    spoiled: true,
                };
            },
        ),
        (
            "a self attestation by another algorithm",
            Some("a self attestation by another algorithm"),
            |a| {
                a.format = "packed";
                a.statement = Statement::SelfSigned {
                    alg: -7,
                    spoiled: false,
                };
            },
        ),
        ("a certificate chain", Some("not a self attestation"), |a| {
            // {"alg": -49, "sig": h'', "x5c": []}
            a.format = "packed";
            a.statement = Statement::Raw(vec![
                0xa3, 0x63, b'a', b'l', b'g', 0x38, 0x30, 0x63, b's', b'i', b'g', 0x40, 0x63, b'x',
                b'5', b'c', 0x80,
            ]);
        }),
    ];
    let rp = offering();
    let started = start(&rp, CredentialKind::Passkey, &[]);
    let finish = |answer: &Registration| {
        rp.finish_registration(CredentialKind::Passkey, &started.state, &answer.bytes())
    };
    let mut authenticator = MlDsaAuthenticator::new(-49);
    finish(&authenticator.registration(&started.options)).expect("unspoiled, it is accepted");
    for (what, message, spoil) in spoilers {
        let mut answer = authenticator.registration(&started.options);
        spoil(&mut answer);
        match message {
            Some(message) => assert_eq!(why(finish(&answer)), message, "{what}"),
            // An answer the library is left to judge, in its own words.
            None => assert!(finish(&answer).is_err(), "{what}"),
        }
    }
}

#[test]
fn an_algorithm_the_state_did_not_offer_is_refused() {
    let rp = offering();
    let started = start(&rp, CredentialKind::Passkey, &[]);
    let mut state: Value = serde_json::from_slice(&started.state).expect("a state");
    state["offered"]
        .as_array_mut()
        .expect("a list")
        .retain(|alg| alg.as_i64() != Some(-49));
    let answer = MlDsaAuthenticator::new(-49)
        .registration(&started.options)
        .bytes();
    assert!(matches!(
        rp.finish_registration(CredentialKind::Passkey, &bytes(&state), &answer),
        Err(WebAuthnError::Refused(why)) if why == "an algorithm that wasn't offered"
    ));
}

#[test]
fn an_excluded_id_is_refused_for_mldsa_too() {
    let rp = offering();
    let mut authenticator = MlDsaAuthenticator::new(-49);
    let exclude = [authenticator.credential_id.clone()];
    let started = start(&rp, CredentialKind::Passkey, &exclude);
    let answer = authenticator.registration(&started.options).bytes();
    assert!(is_refused(rp.finish_registration(
        CredentialKind::Passkey,
        &started.state,
        &answer
    )));
}

#[test]
fn wrong_mldsa_sign_ins_are_refused() {
    let spoilers: [SpoiltSignIn; 24] = [
        ("another challenge", "an answer to another challenge", |a| {
            a.client_data["challenge"] = json!("AAAA");
        }),
        ("another origin", "another origin", |a| {
            a.client_data["origin"] = json!("https://evil.test");
        }),
        ("cross origin", "a cross-origin credential", |a| {
            a.client_data["crossOrigin"] = json!(true)
        }),
        ("a top origin", "a framed page", |a| {
            a.client_data["topOrigin"] = json!("https://evil.test");
        }),
        (
            "a registration's client data",
            "another type of client data",
            |a| {
                a.client_data["type"] = json!("webauthn.create");
            },
        ),
        ("another relying party", "another relying party", |a| {
            a.rp_id = "evil.test".to_owned()
        }),
        ("the appid", "another relying party", |a| {
            a.rp_id = "https://kemlock.test/app-id.json".to_owned();
            a.extensions = json!({"appid": true});
        }),
        ("no user presence", "the user wasn't present", |a| {
            a.flags = UV
        }),
        ("no user verification", "the user wasn't verified", |a| {
            a.flags = UP
        }),
        (
            "backed up but not eligible",
            "backed up but not backup eligible",
            |a| a.flags |= BS,
        ),
        (
            "attested credential data",
            "attested credential data at a sign-in",
            |a| a.flags |= AT,
        ),
        (
            "trailing bytes",
            "the authenticator data has the wrong end",
            |a| a.tail = vec![0],
        ),
        (
            "a map without the flag",
            "the authenticator data has the wrong end",
            |a| a.tail = vec![0xa0],
        ),
        (
            "the flag without a map",
            "the authenticator data has the wrong end",
            |a| a.flags |= ED,
        ),
        (
            "two maps",
            "the authenticator data has the wrong end",
            |a| {
                a.flags |= ED;
                a.tail = vec![0xa0, 0xa0];
            },
        ),
        ("a changed signature", "the signature doesn't verify", |a| {
            a.spoil = |s| s[0] ^= 1
        }),
        ("a short signature", "the signature doesn't verify", |a| {
            a.spoil = |s| {
                s.pop();
            };
        }),
        ("a long signature", "the signature doesn't verify", |a| {
            a.spoil = |s| s.push(0)
        }),
        ("no signature", "the signature doesn't verify", |a| {
            a.spoil = Vec::clear
        }),
        (
            "another key's signature",
            "the signature doesn't verify",
            |a| a.seed[0] ^= 1,
        ),
        (
            "a counter that did not grow",
            "the signature counter didn't grow",
            |a| a.counter = 5,
        ),
        (
            "a counter that went back",
            "the signature counter didn't grow",
            |a| a.counter = 4,
        ),
        (
            "a counter that went to zero",
            "the signature counter didn't grow",
            |a| a.counter = 0,
        ),
        (
            "another response type",
            "not a public key credential",
            |a| a.kind = "password",
        ),
    ];
    let rp = offering();
    let mut authenticator = MlDsaAuthenticator::new(-49);
    authenticator.counter = 5;
    let made = register_ml_dsa(&rp, CredentialKind::Passkey, &mut authenticator);
    let started = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");
    let finish = |answer: &SignInAnswer| {
        rp.finish_authentication(
            CredentialKind::Passkey,
            &started.state,
            &answer.bytes(),
            &[made.credential.as_slice()],
        )
    };
    finish(&authenticator.assertion(&started.options)).expect("unspoiled, it is accepted");
    for (what, message, spoil) in spoilers {
        let mut answer = authenticator.assertion(&started.options);
        spoil(&mut answer);
        assert_eq!(why(finish(&answer)), message, "{what}");
    }
}

#[test]
fn a_counter_that_stays_at_zero_is_accepted() {
    let rp = offering();
    let mut authenticator = MlDsaAuthenticator::new(-48);
    let made = register_ml_dsa(&rp, CredentialKind::Passkey, &mut authenticator);
    let started = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");
    let mut answer = authenticator.assertion(&started.options);
    answer.counter = 0;
    rp.finish_authentication(
        CredentialKind::Passkey,
        &started.state,
        &answer.bytes(),
        &[made.credential.as_slice()],
    )
    .expect("an authenticator that doesn't count");
}

#[test]
fn backup_eligibility_only_goes_from_false_to_true() {
    let rp = offering();
    let mut authenticator = MlDsaAuthenticator::new(-48);
    let made = register_ml_dsa(&rp, CredentialKind::Passkey, &mut authenticator);
    assert_eq!(stored(&made.credential)["backup_eligible"], false);
    let started = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");

    let mut answer = authenticator.assertion(&started.options);
    answer.flags |= BE | BS;
    let upgraded = rp
        .finish_authentication(
            CredentialKind::Passkey,
            &started.state,
            &answer.bytes(),
            &[made.credential.as_slice()],
        )
        .expect("a credential that became synced");
    let kept = stored(&upgraded.credential);
    assert_eq!(kept["backup_eligible"], true);
    assert_eq!(kept["backup_state"], true);

    let answer = authenticator.assertion(&started.options);
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::Passkey,
        &started.state,
        &answer.bytes(),
        &[upgraded.credential.as_slice()],
    )));
}

#[test]
fn a_passkey_keeps_needing_user_verification_in_a_security_key_ceremony() {
    let rp = offering();
    let mut authenticator = MlDsaAuthenticator::new(-49);
    let made = register_ml_dsa(&rp, CredentialKind::Passkey, &mut authenticator);
    let credentials = [made.credential.as_slice()];
    let started = rp
        .start_authentication(CredentialKind::SecurityKey, &credentials)
        .expect("options");
    let mut answer = authenticator.assertion(&started.options);
    answer.flags = UP;
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::SecurityKey,
        &started.state,
        &answer.bytes(),
        &credentials,
    )));
}

#[test]
fn an_account_with_es256_and_mldsa_credentials_signs_in_with_either() {
    let rp = offering();
    let mut es256 = authenticator();
    let classic = register(&rp, CredentialKind::Passkey, &mut es256);
    let mut ml = MlDsaAuthenticator::new(-50);
    let quantum = register_ml_dsa(&rp, CredentialKind::Passkey, &mut ml);
    let credentials = [classic.credential.as_slice(), quantum.credential.as_slice()];

    for kind in KINDS {
        // A passkey sign-in lists nothing; a proof by either kind lists both.
        let listed: &[&[u8]] = match kind {
            CredentialKind::Passkey => &[],
            CredentialKind::SecurityKey => &credentials,
        };
        let started = rp.start_authentication(kind, listed).expect("options");
        assert_eq!(
            started.options["allowCredentials"].as_array().map(Vec::len),
            Some(listed.len())
        );
        let answer = bytes(&es256.get(&started.options));
        let assertion = rp
            .finish_authentication(kind, &started.state, &answer, &credentials)
            .expect("the ES256 passkey signs in");
        assert_eq!(assertion.credential_id, classic.credential_id);

        let answer = ml.assertion(&started.options).bytes();
        let assertion = rp
            .finish_authentication(kind, &started.state, &answer, &credentials)
            .expect("the ML-DSA passkey signs in");
        assert_eq!(assertion.credential_id, quantum.credential_id);
    }
}

#[test]
fn a_state_answers_only_its_own_ceremony_purpose_and_credentials() {
    let rp = offering();
    let mut authenticator = MlDsaAuthenticator::new(-49);
    let made = register_ml_dsa(&rp, CredentialKind::SecurityKey, &mut authenticator);
    let mut other = MlDsaAuthenticator::new(-49);
    let second = register_ml_dsa(&rp, CredentialKind::SecurityKey, &mut other);
    let both = [made.credential.as_slice(), second.credential.as_slice()];

    let started = rp
        .start_authentication(CredentialKind::SecurityKey, &both[..1])
        .expect("options");
    // A credential the options didn't list.
    let answer = other.assertion(&started.options).bytes();
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::SecurityKey,
        &started.state,
        &answer,
        &both
    )));
    let answer = authenticator.assertion(&started.options).bytes();
    // Another purpose.
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::Passkey,
        &started.state,
        &answer,
        &both
    )));
    // The library's state alone never answers for an ML-DSA credential.
    assert!(is_refused(rp.finish_authentication(
        CredentialKind::SecurityKey,
        &library_state(&started.state),
        &answer,
        &both
    )));
    // Another ceremony's state.
    let registration = start(&rp, CredentialKind::SecurityKey, &[]);
    assert!(matches!(
        rp.finish_authentication(
            CredentialKind::SecurityKey,
            &registration.state,
            &answer,
            &both
        ),
        Err(WebAuthnError::Malformed(_))
    ));
    assert!(matches!(
        rp.finish_registration(
            CredentialKind::SecurityKey,
            &started.state,
            &other.registration(&registration.options).bytes()
        ),
        Err(WebAuthnError::Malformed(_))
    ));
}

#[test]
fn states_and_credentials_of_the_release_before_still_read() {
    let rp = offering();
    let mut es256 = authenticator();

    // A registration that started before the update.
    let started = start(&rp, CredentialKind::Passkey, &[]);
    let answer = bytes(&es256.create(&started.options));
    let made = rp
        .finish_registration(
            CredentialKind::Passkey,
            &library_state(&started.state),
            &answer,
        )
        .expect("the library's state finishes");
    assert!(stored(&made.credential).get("kind").is_none());

    // A sign-in that did.
    let started = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");
    let answer = bytes(&es256.get(&started.options));
    rp.finish_authentication(
        CredentialKind::Passkey,
        &started.state,
        &answer,
        &[made.credential.as_slice()],
    )
    .expect("the library's state finishes");

    // With no ML-DSA credential listed, the state is the library's own.
    let started = rp
        .start_authentication(CredentialKind::SecurityKey, &[made.credential.as_slice()])
        .expect("options");
    let state: Value = serde_json::from_slice(&started.state).expect("a state");
    assert!(state.get("kind").is_none());
}

#[test]
fn a_discoverable_sign_ins_state_is_the_librarys_own() {
    for rp in [rp(), offering()] {
        let started = rp
            .start_authentication(CredentialKind::Passkey, &[])
            .expect("options");
        let state: Value = serde_json::from_slice(&started.state).expect("a state");
        assert!(state.get("kind").is_none());
        assert_eq!(state["credentials"], json!([]));
        assert_eq!(state["challenge"], started.options["challenge"]);
    }
}

#[test]
fn an_mldsa_answer_to_a_state_that_listed_only_an_es256_key_is_refused() {
    let rp = offering();
    let mut es256 = authenticator();
    let classic = register(&rp, CredentialKind::Passkey, &mut es256);
    let mut ml = MlDsaAuthenticator::new(-49);
    let quantum = register_ml_dsa(&rp, CredentialKind::Passkey, &mut ml);
    let credentials = [classic.credential.as_slice(), quantum.credential.as_slice()];
    for kind in KINDS {
        let started = rp
            .start_authentication(kind, &credentials[..1])
            .expect("options");
        let answer = ml.assertion(&started.options).bytes();
        assert!(is_refused(rp.finish_authentication(
            kind,
            &started.state,
            &answer,
            &credentials
        )));
    }
}

#[test]
fn an_unreadable_mldsa_credential_does_not_stop_the_others() {
    let rp = offering();
    let mut es256 = authenticator();
    let classic = register(&rp, CredentialKind::SecurityKey, &mut es256);
    let unreadable = bytes(&json!({"kind": "mldsa", "version": 99}));
    let credentials = [unreadable.as_slice(), classic.credential.as_slice()];
    let started = rp
        .start_authentication(CredentialKind::SecurityKey, &credentials)
        .expect("options");
    assert_eq!(
        started.options["allowCredentials"].as_array().map(Vec::len),
        Some(1)
    );
    let answer = bytes(&es256.get(&started.options));
    rp.finish_authentication(
        CredentialKind::SecurityKey,
        &started.state,
        &answer,
        &credentials,
    )
    .expect("the other key still signs in");

    // With nothing usable at all, there is nothing to ask for.
    assert!(matches!(
        rp.start_authentication(CredentialKind::SecurityKey, &[unreadable.as_slice()]),
        Err(WebAuthnError::Malformed(_))
    ));
}

/// An account's security keys are one sealed row, which on MySQL holds 65,535 bytes. The store's
/// tests put 48 KiB in it; five of the largest keys must come to less.
#[test]
fn five_mldsa87_security_keys_fit_their_row() {
    let rp = offering();
    let row: usize = (0..5)
        .map(|_| {
            let mut authenticator = MlDsaAuthenticator::new(-50);
            authenticator.credential_id = [rand::bytes::<32>().as_slice(), &[7; 991]].concat();
            let made = register_ml_dsa(&rp, CredentialKind::SecurityKey, &mut authenticator);
            assert_eq!(made.credential_id.len(), 1023);
            // As `security_keys.rs` keeps a key: both in base64url, with a name and a slot.
            b64url::encode(&made.credential).len() + b64url::encode(&made.credential_id).len() + 512
        })
        .sum();
    assert!(row < 48 * 1024, "{row}");
}
