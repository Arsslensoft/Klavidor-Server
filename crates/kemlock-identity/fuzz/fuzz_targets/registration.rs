//! An ML-DSA registration answer's attestation object, CBOR and authenticator data: never a panic.
//! The input is the response's `rawId` (32 bytes) and then the attestation object, inside an
//! answer that is otherwise right.

#![no_main]

use kemlock_app::b64url;
use kemlock_app::passkeys::{CredentialKind, RegistrationStart, WebAuthn};
use kemlock_identity::WebAuthnRp;
use libfuzzer_sys::fuzz_target;
use serde_json::json;
use std::sync::LazyLock;

/// The relying party, a registration it started, and the client data that answers it.
static SETUP: LazyLock<(WebAuthnRp, Vec<u8>, String)> = LazyLock::new(|| {
    let rp = WebAuthnRp::new("https://kemlock.test")
        .expect("a relying party")
        .offering_mldsa();
    let started = rp
        .start_registration(&RegistrationStart {
            kind: CredentialKind::Passkey,
            user_handle: &[7; 16],
            user_name: "sam@example.org",
            display_name: "Sam",
            exclude: &[],
        })
        .expect("options");
    let client_data = json!({
        "type": "webauthn.create",
        "challenge": started.options["challenge"],
        "origin": "https://kemlock.test",
        "crossOrigin": false,
    });
    let client_data = b64url::encode(client_data.to_string().as_bytes());
    (rp, started.state, client_data)
});

fuzz_target!(|data: &[u8]| {
    let Some((raw_id, object)) = data.split_at_checked(32) else {
        return;
    };
    let (rp, state, client_data) = &*SETUP;
    let id = b64url::encode(raw_id);
    let answer = json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {
            "attestationObject": b64url::encode(object),
            "clientDataJSON": client_data,
        },
    })
    .to_string();
    let _ = rp.finish_registration(CredentialKind::Passkey, state, answer.as_bytes());
});
