//! A stored credential or a ceremony's state, ours or the library's, that isn't what it should be:
//! an error, never a panic.

#![no_main]

use kemlock_app::passkeys::{CredentialKind, WebAuthn};
use kemlock_identity::WebAuthnRp;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static RP: LazyLock<WebAuthnRp> =
    LazyLock::new(|| WebAuthnRp::new("https://kemlock.test").expect("a relying party"));

const ANSWER: &[u8] = br#"{"id":"ERER","rawId":"ERER","type":"public-key","response":{"authenticatorData":"AA","clientDataJSON":"e30","signature":"AA","attestationObject":"oA"}}"#;

fuzz_target!(|data: &[u8]| {
    let _ = RP.start_authentication(CredentialKind::SecurityKey, &[data]);
    let _ = RP.finish_registration(CredentialKind::Passkey, data, ANSWER);
    let _ = RP.finish_authentication(CredentialKind::Passkey, data, ANSWER, &[data]);
});
