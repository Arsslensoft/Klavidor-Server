//! `/kem/v1/webauthn`: a page of this server that a client which is not a page of it (the browser
//! extension) opens to run a passkey or security-key ceremony with PRF for the server's relying
//! party. WebAuthn binds an answer to the origin of the page that asks, so only a page on this
//! server's own origin can ask for this server's passkeys.
//!
//! The page is static, and its script and its style are files of their own, so the policy below
//! allows no inline script and no inline style. The request travels in the URL fragment, which no server sees, and the answer goes
//! only to an extension redirect address (or opener) whose id `KEMLOCK_BROWSER_EXTENSION_IDS`
//! names; the page reads that list from a `<meta>` tag.
//!
//! The page makes a credential only from options this server signed ([`sign_options`]): the
//! signing key comes from `server.key`, the same on every replica, and its public half is in a
//! `<meta>` tag too.

use crate::problem::Problem;
use crate::state::{Api, Crypto, Store};
use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use kemlock_app::b64url;
use kemlock_app::ports::TokenSigner;
use kemlock_crypto::p256::SigningKey;
use serde::Serialize;
use serde_json::{Value, json};
use utoipa::ToSchema;

const PAGE: &str = include_str!("../../assets/webauthn.html");
const SCRIPT: &str = include_str!("../../assets/webauthn.js");
const STYLE: &str = include_str!("../../assets/webauthn.css");

/// Says what a signature of this key is for.
const OPTIONS_CONTEXT: &[u8] = b"kemlock/v1/webauthn-create-options\n";
/// How long signed options can be used.
const OPTIONS_LIFETIME_SECS: i64 = 300;

/// What the page's HTML carries where the key that checks signed options goes.
const KEY_PLACEHOLDER: &str = "{{options-key}}";

/// Creation options as the page takes them: its `options` and `sig` parameters.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConnectorOptions {
    /// The creation options, bare, with `timeout` and `expiresAt`, base64url of their JSON.
    pub(crate) options: String,
    /// The server's signature of those bytes.
    pub(crate) signature: String,
}

/// Signs `options` (as `navigator.credentials.create` takes them, bare or under `publicKey`) for
/// the connector page.
pub(crate) fn sign_options(
    key: &SigningKey,
    options: &Value,
    now: i64,
) -> Result<ConnectorOptions, Problem> {
    let bare = options.get("publicKey").unwrap_or(options);
    let mut bare = bare
        .as_object()
        .cloned()
        .ok_or_else(|| Problem::bad_request("the creation options aren't an object"))?;
    bare.entry("timeout")
        .or_insert_with(|| json!(OPTIONS_LIFETIME_SECS * 1000));
    bare.insert("expiresAt".to_owned(), json!(now + OPTIONS_LIFETIME_SECS));
    let bytes = serde_json::to_vec(&bare)
        .map_err(|_| Problem::bad_request("the creation options can't be written"))?;
    let signature = key.sign(&[OPTIONS_CONTEXT, &bytes].concat());
    Ok(ConnectorOptions {
        options: b64url::encode(&bytes),
        signature: b64url::encode(&signature),
    })
}

/// The public half of `key`, as the page imports it: an uncompressed point, base64url.
fn public_point(key: &SigningKey) -> String {
    let (x, y) = key.public_xy();
    b64url::encode(&[&[0x04u8][..], &x, &y].concat())
}

/// What the page's HTML carries where the allowlist goes.
const IDS_PLACEHOLDER: &str = "{{extension-ids}}";

/// The page's policy: its own script and style and nothing else, no connections, no framing, no forms, and
/// Trusted Types required so no string reaches a script sink.
pub(crate) const CONNECTOR_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; \
     form-action 'none'; frame-ancestors 'none'; connect-src 'none'; \
     require-trusted-types-for 'script'";

/// The page with the allowlist in it. The ids are letters and digits only (the config refuses
/// anything else), and are escaped again here so no value can leave the attribute.
pub(crate) fn render(ids: &[String], options_key: &str) -> String {
    let list = ids
        .iter()
        .filter(|id| id.chars().all(|c| c.is_ascii_alphanumeric()))
        .cloned()
        .collect::<Vec<_>>()
        .join(",");
    PAGE.replace(IDS_PLACEHOLDER, &list)
        .replace(KEY_PLACEHOLDER, options_key)
}

fn respond(content_type: &'static str, cache: &'static str, body: String) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONNECTOR_CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    // The page needs its opener (the extension that opened it), so no opener policy is set;
    // other pages can't read it, and it answers only the allowlist.
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    response
}

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> Api<S, P, K> {
    /// `GET /kem/v1/webauthn`: the connector page.
    pub(crate) async fn handle_webauthn_page(State(api): State<Self>) -> Response {
        respond(
            "text/html; charset=utf-8",
            "no-store",
            render(
                &api.config.browser_extension_ids,
                &public_point(&api.options_key),
            ),
        )
    }

    /// `GET /kem/v1/webauthn/connector.js`: the page's script.
    pub(crate) async fn handle_webauthn_script() -> Response {
        respond(
            "text/javascript; charset=utf-8",
            "no-cache",
            SCRIPT.to_owned(),
        )
    }

    /// `GET /kem/v1/webauthn/connector.css`: the page's look.
    pub(crate) async fn handle_webauthn_style() -> Response {
        respond("text/css; charset=utf-8", "no-cache", STYLE.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_carries_the_allowlist() {
        let page = render(
            &[
                "abcdefghijklmnopabcdefghijklmnop".to_owned(),
                "0a1b".to_owned(),
            ],
            "BPoint",
        );
        assert!(page.contains(
            "<meta name=\"kemlock-extension-ids\" content=\"abcdefghijklmnopabcdefghijklmnop,0a1b\">"
        ));
        assert!(!page.contains(IDS_PLACEHOLDER));
        assert!(page.contains("<meta name=\"kemlock-options-key\" content=\"BPoint\">"));
    }

    #[test]
    fn an_empty_allowlist_is_an_empty_attribute() {
        assert!(render(&[], "").contains("name=\"kemlock-extension-ids\" content=\"\""));
    }

    #[test]
    fn a_value_that_could_leave_the_attribute_is_dropped() {
        let page = render(&["\"><script>x</script>".to_owned(), "ok1".to_owned()], "");
        assert!(page.contains("content=\"ok1\""));
        assert!(!page.contains("<script>x"));
    }

    #[test]
    fn the_page_has_no_inline_script_or_style() {
        let page = render(&[], "");
        assert_eq!(page.matches("<script").count(), 1);
        assert!(page.contains("<script src=\"/kem/v1/webauthn/connector.js\"></script>"));
        assert!(!page.contains("<style"));
        assert!(!page.contains(" style="));
        assert!(!page.contains(" onclick="));
    }

    #[test]
    fn the_script_names_both_modes_and_pins_the_relying_party() {
        assert!(SCRIPT.contains("navigator.credentials.get"));
        assert!(SCRIPT.contains("navigator.credentials.create"));
        assert!(SCRIPT.contains("mode !== null && mode !== 'get' && !creating"));
        assert!(SCRIPT.contains("rp.id !== window.location.hostname"));
        assert!(!SCRIPT.contains("innerHTML"));
    }

    #[test]
    fn the_apps_callback_is_one_exact_text_and_answers_in_the_query() {
        assert!(SCRIPT.contains("var APP_REDIRECT = 'kemlock://sso';"));
        // Compared as text before any parsing, so no variant of it passes.
        assert!(SCRIPT.contains("if (text === APP_REDIRECT) return APP_REDIRECT;"));
        assert_eq!(
            SCRIPT.matches("kemlock://").count(),
            2,
            "the constant and one comment"
        );
        assert!(SCRIPT.contains("delivery.redirect === APP_REDIRECT ? '?' : '#'"));
    }

    #[test]
    fn the_apps_callback_never_gets_an_assertion_or_a_prf_evaluation_of_one() {
        // Get mode for `kemlock://sso` is refused before the options are read or any prompt is
        // shown, so no assertion is made and no PRF is evaluated for it.
        let refusal =
            "if (delivery.redirect === APP_REDIRECT && !creating) throw new Error('invalid');";
        let at = SCRIPT
            .find(refusal)
            .expect("get mode is refused for the app's callback");
        let ceremony = SCRIPT.find(
            "payload = creating ? await make(options, withPrf) : await ask(options, withPrf);",
        );
        assert!(
            at < ceremony.expect("the ceremony"),
            "refused before the ceremony"
        );
        // The request's options are taken from the address in one place, after the refusal. The
        // function that parses signed ones stands higher up in the file and is called from there.
        let read = "params.get('options')";
        assert_eq!(SCRIPT.matches(read).count(), 1);
        assert!(
            at < SCRIPT.find(read).expect("options are read"),
            "refused before the options are read"
        );
        // The last line of defence: an assertion never leaves the page for that address.
        assert!(SCRIPT.contains("if (delivery.redirect === APP_REDIRECT && carriesAssertion(payload)) payload = { error: 'invalid' };"));
        assert!(SCRIPT.contains(
            "response.signature !== undefined || response.attestationObject === undefined"
        ));
        // Its refusal reaches the app as `invalid`, like any other bad request.
        assert!(SCRIPT.contains("if (error && error.message === 'invalid') return 'invalid';"));
    }

    #[test]
    fn the_apps_callback_gets_only_a_sealed_answer_and_needs_the_apps_key() {
        // Without a well-formed `rk` the app's callback is no delivery at all: the page does nothing.
        assert!(SCRIPT.contains("var key = recipientKey(params.get('rk'));"));
        assert!(SCRIPT.contains(
            "return key === null ? null : { redirect: target, key: key, secret: asked.secret };"
        ));
        assert!(SCRIPT.contains("return key.length === 65 && key[0] === 4 ? key : null;"));
        // The whole body is sealed: ECDH P-256, HKDF-SHA-256 (salt epk || rk) and AES-256-GCM bound to the state.
        assert!(SCRIPT.contains("var SEAL_INFO = 'kemlock-webauthn-result-v1';"));
        assert!(SCRIPT.contains("{ name: 'ECDH', namedCurve: 'P-256' }"));
        assert!(SCRIPT.contains("{ name: 'ECDH', public: peer }"));
        assert!(SCRIPT.contains("salt: join(epk, key)"));
        assert!(SCRIPT.contains(
            "{ name: 'AES-GCM', iv: nonce, additionalData: new TextEncoder().encode(state) }"
        ));
        assert!(
            SCRIPT.contains("tail = 'epk=' + encode(box.epk) + '&result=' + encode(box.sealed)")
        );
        // The page's one-time private key is not extractable, and a failure to seal sends nothing.
        assert!(SCRIPT.contains("crypto.subtle.generateKey(curve, false, ['deriveBits'])"));
        assert!(SCRIPT.contains("so it was not sent"));
        // The plain form is only the extension's: the one place `result=` is built from the JSON text itself.
        assert_eq!(
            SCRIPT
                .matches("'result=' + encode(new TextEncoder().encode(text))")
                .count(),
            1
        );
    }

    #[test]
    fn a_request_for_the_second_seal_is_never_answered_under_the_first() {
        assert!(SCRIPT.contains("var SEAL_INFO_2 = 'kemlock-webauthn-result-v2';"));
        // A version the page doesn't know, `rs` without `v=2` and `v=2` without 32 bytes of `rs`
        // are no delivery at all.
        assert!(
            SCRIPT
                .contains("if (version === null) return text === null ? { secret: null } : null;")
        );
        assert!(SCRIPT.contains("if (version !== '2' || text === null) return null;"));
        assert!(SCRIPT.contains("return secret.length === 32 ? { secret: secret } : null;"));
        assert!(SCRIPT.contains("if (asked === null) return null;"));
        // Neither is an answer in the clear.
        assert!(
            SCRIPT.contains(
                "if (target !== APP_REDIRECT) return asked.secret === null ? { redirect: target } : null;"
            )
        );
        assert!(SCRIPT.contains("if (asked.secret === null && id && "));
    }

    #[test]
    fn the_request_leaves_the_address_before_anything_else() {
        let body = SCRIPT.find("(function () {").expect("the script's body");
        let forget = SCRIPT
            .find("window.history.replaceState(null, '', window.location.pathname);")
            .expect("the request is taken out of the address");
        for later in ["document.", "navigator.credentials", "say("] {
            assert!(
                SCRIPT[body..]
                    .find(later)
                    .is_none_or(|at| forget < body + at),
                "{later}"
            );
        }
    }

    #[test]
    fn an_already_registered_authenticator_is_its_own_answer() {
        assert!(SCRIPT.contains("error.name === 'InvalidStateError') return 'exists';"));
        assert!(SCRIPT.contains("\"exists\""));
    }

    #[test]
    fn the_result_does_not_stay_in_the_apps_fallback_link() {
        assert!(SCRIPT.contains("back.removeAttribute('href');"));
        assert!(SCRIPT.contains("window.setTimeout(clearBack, 60000);"));
        assert!(SCRIPT.contains("window.addEventListener('pagehide', clearBack);"));
    }

    #[test]
    fn the_policy_allows_no_inline_script() {
        assert!(CONNECTOR_CSP.contains("script-src 'self';"));
        assert!(!CONNECTOR_CSP.contains("unsafe-inline"));
        assert!(!CONNECTOR_CSP.contains("unsafe-eval"));
        // The style can fetch nothing either: no import, no font, no picture.
        assert!(!STYLE.contains("@import"));
        assert!(!STYLE.contains("url("));
    }

    #[test]
    fn signed_options_are_bare_and_run_out() {
        let key = SigningKey::generate();
        let signed =
            sign_options(&key, &json!({"publicKey": {"challenge": "Yw"}}), 1000).expect("signed");
        let bytes = b64url::decode(&signed.options).expect("base64url");
        let options: Value = serde_json::from_slice(&bytes).expect("JSON");
        assert_eq!(options["challenge"], "Yw");
        assert_eq!(options["expiresAt"], 1300);
        assert_eq!(options["timeout"], 300_000);
        let (x, y) = key.public_xy();
        let signature = b64url::decode(&signed.signature).expect("base64url");
        kemlock_crypto::p256::verify_es256(&x, &y, &[OPTIONS_CONTEXT, &bytes].concat(), &signature)
            .expect("the signature is the key's");
        assert!(SCRIPT.contains("kemlock/v1/webauthn-create-options\\n"));
    }
}
