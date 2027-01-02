//! The provider's redirect back to the server. The callback doesn't sign anyone in: it checks the
//! sealed `state` is ours and fresh. A provider error is sent on to the app at once. A success
//! holds the one-time code until the person continues on a page that names the device, so another
//! app that claimed the `kemlock` scheme does not get the code from a silent redirect. Taking the
//! code is still useless without the phone's PKCE verifier and DPoP key, which `finish` checks.

use crate::ports::{Clock, SecretSeal};
use crate::sso::config::{APP_REDIRECT, SsoConfig};
use crate::sso::error::SsoError;
use crate::sso::state::{
    PURPOSE_CODE, PURPOSE_HOLD, PURPOSE_STATE, SsoCode, SsoHold, SsoState, open_value, seal_value,
};
use kemlock_domain::DeviceKind;

#[derive(Debug)]
pub struct SsoCallback<S, E> {
    pub seal: S,
    pub env: E,
    pub config: SsoConfig,
}

/// The query parameters the provider sent back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallbackInput {
    /// The sealed state `start` sent to the provider.
    pub state: String,
    pub code: Option<String>,
    /// The OAuth error code, when the person declined or the provider refused.
    pub error: Option<String>,
}

/// What the callback does with the browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallbackOutcome {
    /// The provider reported a failure: send the browser on at once.
    Redirect(String),
    /// Sign-in succeeded: show the page. The code is released only when `hold` is continued.
    Hold {
        /// The device named on the page.
        device: String,
        /// The sealed hold the page posts.
        hold: String,
    },
}

/// The OAuth error codes (RFC 6749 section 4.1.2.1, OpenID Connect Core section 3.1.2.6) passed
/// on to the app; anything else becomes `server_error`.
const PASSED_ERRORS: [&str; 8] = [
    "access_denied",
    "login_required",
    "interaction_required",
    "consent_required",
    "account_selection_required",
    "invalid_request",
    "temporarily_unavailable",
    "server_error",
];

impl<S: SecretSeal, E: Clock> SsoCallback<S, E> {
    /// Checks the sealed state. A provider error is a redirect to the app. A success is a hold:
    /// the one-time code is not in a redirect until [`Self::continue_hold`]. `BadState` when the
    /// sealed state isn't ours or has expired, in which case there is nowhere safe to redirect.
    pub fn execute(&self, input: CallbackInput) -> Result<CallbackOutcome, SsoError> {
        let state: SsoState =
            open_value(&self.seal, PURPOSE_STATE, &input.state).ok_or(SsoError::BadState)?;
        let now = self.env.now();
        if now.unix_timestamp() >= state.expires_at {
            return Err(SsoError::BadState);
        }
        // The redirect was checked at `start`, and sealing keeps it from being swapped; check
        // again anyway, since it is where a code is sent.
        let kind = if state.browser {
            DeviceKind::KemlockBrowser
        } else {
            DeviceKind::Other
        };
        if !self.config.redirect_allowed_for(&state.redirect, kind) {
            return Err(SsoError::BadState);
        }

        if let Some(error) = input.error {
            let code = if PASSED_ERRORS.contains(&error.as_str()) {
                error.as_str()
            } else {
                "server_error"
            };
            return Ok(CallbackOutcome::Redirect(app_redirect(
                &state.redirect,
                &format!("error={code}&state={}", state.app_state),
            )));
        }

        let provider_code = input
            .code
            .filter(|c| !c.is_empty() && c.len() <= 2048)
            .ok_or(SsoError::Invalid("the provider sent no code"))?;
        let expires_at = (now + self.config.code_ttl).unix_timestamp();
        let device = shown_device(&state);
        let code = SsoCode {
            expires_at,
            provider_code,
            provider_verifier: state.provider_verifier,
            nonce: state.nonce,
            app_challenge: state.app_challenge,
            jkt: state.jkt,
            browser: state.browser,
            fresh_after: state.fresh_after,
            must_be_fresh: state.must_be_fresh,
        };
        let hold = seal_value(
            &self.seal,
            PURPOSE_HOLD,
            &SsoHold {
                expires_at,
                redirect: state.redirect,
                app_state: state.app_state,
                code,
                device: device.clone(),
            },
        );
        Ok(CallbackOutcome::Hold { device, hold })
    }

    /// Releases the one-time code: the app's redirect with `code` and `state`. `BadState` when
    /// the hold isn't ours or has expired.
    pub fn continue_hold(&self, hold: &str) -> Result<String, SsoError> {
        let held: SsoHold = open_value(&self.seal, PURPOSE_HOLD, hold).ok_or(SsoError::BadState)?;
        if self.env.now().unix_timestamp() >= held.expires_at {
            return Err(SsoError::BadState);
        }
        let kind = if held.code.browser {
            DeviceKind::KemlockBrowser
        } else {
            DeviceKind::Other
        };
        if !self.config.redirect_allowed_for(&held.redirect, kind) {
            return Err(SsoError::BadState);
        }
        Ok(app_redirect(
            &held.redirect,
            &format!(
                "code={}&state={}",
                seal_value(&self.seal, PURPOSE_CODE, &held.code),
                held.app_state
            ),
        ))
    }
}

fn app_redirect(redirect: &str, query: &str) -> String {
    let separator = if redirect.contains('?') { '&' } else { '?' };
    format!("{redirect}{separator}{query}")
}

fn shown_device(state: &SsoState) -> String {
    if let Some(name) = state.device_name.as_deref() {
        let cleaned = kemlock_domain::Device::clean_name(name);
        if cleaned != "Unnamed device" {
            return cleaned;
        }
    }
    if state.redirect == APP_REDIRECT {
        "the Klavidor app".to_owned()
    } else if state.browser {
        "the browser extension".to_owned()
    } else {
        "this browser".to_owned()
    }
}
