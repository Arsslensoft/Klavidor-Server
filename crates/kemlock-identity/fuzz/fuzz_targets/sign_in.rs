//! An ML-DSA sign-in answer's authenticator data and signature: never a panic. The input is the
//! length of the authenticator data (two bytes), the data, and then the signature, inside an answer
//! that is otherwise right.

#![no_main]

use kemlock_app::b64url;
use kemlock_app::passkeys::{CredentialKind, WebAuthn};
use kemlock_identity::WebAuthnRp;
use libfuzzer_sys::fuzz_target;
use serde_json::json;
use std::sync::LazyLock;

struct Setup {
    rp: WebAuthnRp,
    state: Vec<u8>,
    client_data: String,
    id: String,
    credential: Vec<u8>,
}

static SETUP: LazyLock<Setup> = LazyLock::new(|| {
    let rp = WebAuthnRp::new("https://kemlock.test").expect("a relying party");
    let started = rp
        .start_authentication(CredentialKind::Passkey, &[])
        .expect("options");
    let client_data = json!({
        "type": "webauthn.get",
        "challenge": started.options["challenge"],
        "origin": "https://kemlock.test",
        "crossOrigin": false,
    });
    let id = b64url::encode(&[0x11; 32]);
    // A stored ML-DSA-44 credential. Its key verifies nothing the fuzzer will find.
    let credential = json!({
        "kind": "mldsa",
        "version": 1,
        "cred_id": id,
        "alg": -48,
        "public_key": b64url::encode(&[0; 1312]),
        "counter": 0,
        "backup_eligible": false,
        "backup_state": false,
        "user_verified": true,
        "uv_required": true,
    });
    Setup {
        rp,
        state: started.state,
        client_data: b64url::encode(client_data.to_string().as_bytes()),
        id,
        credential: credential.to_string().into_bytes(),
    }
});

fuzz_target!(|data: &[u8]| {
    let Some((length, rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let length = usize::from(u16::from_be_bytes(*length)).min(rest.len());
    let (auth_data, signature) = rest.split_at(length);
    let setup = &*SETUP;
    let answer = json!({
        "id": setup.id,
        "rawId": setup.id,
        "type": "public-key",
        "response": {
            "authenticatorData": b64url::encode(auth_data),
            "clientDataJSON": setup.client_data,
            "signature": b64url::encode(signature),
        },
    })
    .to_string();
    let _ = setup.rp.finish_authentication(
        CredentialKind::Passkey,
        &setup.state,
        answer.as_bytes(),
        &[&setup.credential],
    );
});
