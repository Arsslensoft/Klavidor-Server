//! Your data: `GET /kem/v1/account/export` and `DELETE /kem/v1/account` (GDPR Art. 15 and 17, CCPA
//! right to know and delete).
//!
//! The export is the server's record of the account as JSON plus its encrypted vault as stored.
//! The deletion needs the password again: the body carries the last two messages of a fresh OPAQUE
//! login (`POST /kem/v1/auth/opaque/start` first, with the same device key). An account with no
//! password proves itself as [`owner_proof`](super::reauth::owner_proof) says instead. With a
//! second step on, it needs `proof` too, a fresh code of the kind turning a second step off takes (the code mailed
//! by `POST /kem/v1/account/two-factor/proof`, an authenticator code or the recovery code), so a
//! stolen access token or a stolen password alone can't erase an account. Both call the use cases
//! the admin console calls for a request.
//!
//! These routes need a store that also keeps the privacy tables, which `SqlStore` does and the
//! shared [`Store`] bound doesn't say, so they have a router of their own, merged beside the main
//! one like the spaces router.

use super::guard;
use crate::extract::{Authed, Body, DPOP_NONCE};
use crate::openapi::ProblemDoc;
use crate::problem::{Problem, rate_limited};
use crate::ratelimit::Limiter;
use crate::state::{Api, Crypto, Store};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use kemlock_app::AppError;
use kemlock_app::ports::{TokenSigner, UserRepo};
use kemlock_app::privacy::{
    AccountData, AccountEraser, EXPORT_CLOSING, EraseAccount, Erasure, ErasureFiles, ExportAccount,
    PrivacyLog, PrivacySettings, Requester, export_item,
};
use kemlock_domain::{Owner, UserId, VersionVector};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};
use time::format_description::well_known::Rfc3339;
use utoipa::{OpenApi, ToSchema};

/// Exports per account an hour: each reads the whole vault.
const EXPORTS_PER_HOUR: u32 = 5;

/// What a second export asked for while one runs is told to wait.
const EXPORT_BUSY_RETRY_SECS: u64 = 60;

/// How long an export waits for its reader to take the next piece.
const EXPORT_IDLE: std::time::Duration = std::time::Duration::from_secs(60);

/// The accounts with an export under way: one at a time each.
#[derive(Default)]
struct RunningExports(Mutex<HashSet<UserId>>);

/// One account's place in [`RunningExports`], given back when dropped.
struct ExportClaim {
    running: Arc<RunningExports>,
    user: UserId,
}

impl ExportClaim {
    fn take(running: &Arc<RunningExports>, user: UserId) -> Option<ExportClaim> {
        let mut set = running.0.lock().unwrap_or_else(PoisonError::into_inner);
        set.insert(user).then(|| ExportClaim {
            running: running.clone(),
            user,
        })
    }
}

impl Drop for ExportClaim {
    fn drop(&mut self) {
        self.running
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.user);
    }
}

/// What the account routes need beyond the API's own store: the privacy tables and the files.
/// `SqlStore` is the first; the server supplies the other.
pub trait AccountServices:
    AccountData + AccountEraser + PrivacyLog + PrivacySettings + Clone + 'static
{
}

impl<T> AccountServices for T where
    T: AccountData + AccountEraser + PrivacyLog + PrivacySettings + Clone + 'static
{
}

struct Env<S, P, K, A, F> {
    api: Api<S, P, K>,
    privacy: A,
    files: F,
    exports: Arc<Limiter>,
    running: Arc<RunningExports>,
}

impl<S, P, K, A: Clone, F: Clone> Clone for Env<S, P, K, A, F> {
    fn clone(&self) -> Self {
        Env {
            api: self.api.clone(),
            privacy: self.privacy.clone(),
            files: self.files.clone(),
            exports: self.exports.clone(),
            running: self.running.clone(),
        }
    }
}

/// An authenticated request: `Authed`, extracted from this router's state.
struct Caller(Authed);

impl<S, P, K, A, F> FromRequestParts<Env<S, P, K, A, F>> for Caller
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AccountServices,
    F: ErasureFiles + Clone + 'static,
{
    type Rejection = Problem;

    async fn from_request_parts(
        parts: &mut Parts,
        env: &Env<S, P, K, A, F>,
    ) -> Result<Self, Problem> {
        Authed::from_request_parts(parts, &env.api)
            .await
            .map(Caller)
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EraseRequest {
    /// What `POST /auth/opaque/start` answered, unread. Needed when the account has a password.
    pub(crate) login_state: Option<String>,
    /// The client's OPAQUE `CredentialFinalization`. Needed when the account has a password.
    pub(crate) finalization: Option<String>,
    /// A fresh proof. With a password, needed beside it when a second step is on: the code mailed
    /// by `POST /kem/v1/account/two-factor/proof`, a current code of the authenticator app, the
    /// recovery code, or a security key's or passkey's answer; a code works once. With no
    /// password, the answer of a passkey or security key; an account with neither needs none, but
    /// a single sign-on of the last 10 minutes (else `sign-in-again`).
    pub(crate) proof: Option<crate::dto::FreshProof>,
}

/// `GET /kem/v1/account/export`.
async fn export_account<S, P, K, A, F>(
    State(env): State<Env<S, P, K, A, F>>,
    caller: Caller,
) -> Result<Response, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AccountServices,
    F: ErasureFiles + Clone + 'static,
{
    let user = caller.0.actor.user;
    // Asked first, so a refusal here doesn't count towards the hour.
    let claim = ExportClaim::take(&env.running, user)
        .ok_or_else(|| rate_limited(EXPORT_BUSY_RETRY_SECS))?;
    guard(&env.exports, &user.to_string(), env.api.now())?;
    let head = ExportAccount {
        users: env.api.store.clone(),
        data: env.privacy.clone(),
        log: env.privacy.clone(),
        clock: env.api.crypto.clone(),
    }
    .begin(user, Requester::Account)
    .await?;
    let disposition = format!("attachment; filename=\"{}\"", head.file_name);
    let disposition = HeaderValue::from_str(&disposition)
        .map_err(|_| AppError::Store("the export's file name is not a header".to_owned()))?;
    // The vault is read and written a page at a time, the claim held until the last one.
    let state = (env.privacy.clone(), Some(VersionVector::new()), claim);
    let mut response = crate::stream::json_list(
        head.opening(),
        EXPORT_CLOSING,
        state,
        move |(data, cursor, claim)| async move {
            let Some(cursor) = cursor else {
                return Ok(None);
            };
            let (items, next) = data
                .vault_page(user, &cursor)
                .await
                .map_err(|e| e.to_string())?;
            let elements = items
                .iter()
                .map(|item| export_item(item).to_string())
                .collect();
            Ok(Some((elements, (data, next, claim))))
        },
    );
    // The claim is in the body: a client that stops reading gives it up with the rest.
    response = crate::stream::cut_when_idle(response, EXPORT_IDLE);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// `DELETE /kem/v1/account`: 204 when the account is erased; 202 with the due date when the admin
/// gave deleted accounts a grace period.
async fn erase_account<S, P, K, A, F>(
    State(env): State<Env<S, P, K, A, F>>,
    caller: Caller,
    body: Body,
) -> Result<Response, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AccountServices,
    F: ErasureFiles + Clone + 'static,
{
    let api = &env.api;
    let request: EraseRequest = body.json()?;
    let user = UserRepo::by_id(&api.store, caller.0.actor.user)
        .await
        .map_err(AppError::from)?
        .ok_or_else(|| Problem::from(AppError::Unauthorized))?;

    // What can be known to be wrong is said before the password or the proof is spent.
    if !env
        .privacy
        .blocking_spaces(user.id)
        .await
        .map_err(AppError::from)?
        .is_empty()
    {
        return Err(AppError::Invalid(
            "the account is the only owner of a space with other members: hand it over or delete the space first",
        )
        .into());
    }
    if user.is_admin()
        && env
            .privacy
            .is_last_admin(user.id)
            .await
            .map_err(AppError::from)?
    {
        return Err(AppError::Invalid("the last admin can't be deleted").into());
    }
    if env
        .privacy
        .home_unsettled(user.id)
        .await
        .map_err(AppError::from)?
    {
        return Err(AppError::HomeUnsettled.into());
    }
    // Something is always asked beside the session, so a stolen one alone erases nothing.
    super::reauth::owner_proof(
        api,
        &caller.0,
        &user,
        request.login_state.as_deref(),
        request.finalization.as_deref(),
        request.proof.as_ref(),
        "a fresh proof is needed beside the password to erase an account with a second step",
    )
    .await?
    .spend(api, &caller.0, &user)
    .await?;

    let erasing = EraseAccount {
        users: api.store.clone(),
        eraser: env.privacy.clone(),
        files: env.files.clone(),
        settings: env.privacy.clone(),
        log: env.privacy.clone(),
        env: api.crypto.clone(),
        notices: api.background_notices(),
    };
    let account = user.id;
    // To its end even if the page is closed: the rows go in one transaction, and the event, the
    // mail and the files follow it.
    let outcome = api
        .background
        .finish("account erasure", async move {
            erasing.execute(account, Requester::Account).await
        })
        .await
        .ok_or_else(|| AppError::Store("the erasure stopped".to_owned()))??;
    // Its other devices ask for changes at once, and learn that their session is over
    api.hub.wake(Owner::User(account));
    api.hub.revoke_user_runners(account);
    Ok(match outcome {
        Erasure::Erased(_) => StatusCode::NO_CONTENT.into_response(),
        Erasure::Scheduled { due } => (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "scheduled",
                "dueAt": due.format(&Rfc3339).unwrap_or_default(),
            })),
        )
            .into_response(),
    })
}

/// Every response carries the current DPoP nonce, as the main router's do.
async fn nonce_header<S, P, K, A, F>(
    State(env): State<Env<S, P, K, A, F>>,
    request: Request,
    next: Next,
) -> Response
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AccountServices,
    F: ErasureFiles + Clone + 'static,
{
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&env.api.dpop.current_nonce(env.api.now())) {
        response.headers_mut().insert(DPOP_NONCE, value);
    }
    response
}

/// The routes of `/kem/v1/account`'s data rights. Merge it beside [`crate::router`]; it has no
/// fallback.
///
/// ```text
/// GET     /kem/v1/account/export   the server's record of the account, plus the vault as stored
/// DELETE  /kem/v1/account          erase the account after re-authenticating
/// ```
pub fn router<S, P, K, A, F>(api: Api<S, P, K>, privacy: A, files: F) -> Router
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    A: AccountServices,
    F: ErasureFiles + Clone + 'static,
{
    let env = Env {
        api,
        privacy,
        files,
        exports: Arc::new(Limiter::new(EXPORTS_PER_HOUR, 3600)),
        running: Arc::default(),
    };
    Router::new()
        .route(
            "/kem/v1/account/export",
            get(export_account::<S, P, K, A, F>),
        )
        .route(
            "/kem/v1/account",
            axum::routing::delete(erase_account::<S, P, K, A, F>),
        )
        .layer(middleware::from_fn_with_state(
            env.clone(),
            nonce_header::<S, P, K, A, F>,
        ))
        .with_state(env)
}

// ---- OpenAPI ----

#[utoipa::path(
    get, path = "/kem/v1/account/export", tag = "account",
    security(("dpop" = [])),
    responses(
        (status = 200, description = "The server's record of the account as JSON, plus the encrypted vault as stored; sent as an attachment"),
        (status = 401, description = "Not signed in", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Five exports an hour", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_export() {}

#[utoipa::path(
    delete, path = "/kem/v1/account", tag = "account",
    security(("dpop" = [])),
    request_body = EraseRequest,
    responses(
        (status = 204, description = "The account is erased"),
        (status = 202, description = "Scheduled: the admin gave deleted accounts a grace period; carries `status` and `dueAt`"),
        (status = 400, description = "The login state was used before, or isn't well formed; the password or the fresh proof is missing (a wrong or used one answers `403 proof-refused`); `sign-in-again` for an account with no password and no passkey whose single sign-on isn't of the last 10 minutes; or the account is the last admin or the only owner of a space with other members", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "Wrong password, or not signed in", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`home-change-waiting`: another server asks to be the home of the account's vault, or of a space that goes with it, and a server admin has to settle that first", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many wrong passwords", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_erase() {}

/// The account routes' part of `/kem/v1/openapi.json`.
#[derive(Debug, OpenApi)]
#[openapi(paths(doc_export, doc_erase), components(schemas(EraseRequest)))]
struct AccountDoc;

/// The documented routes of this module, for `/kem/v1/openapi.json`.
pub(crate) fn document() -> utoipa::openapi::OpenApi {
    AccountDoc::openapi()
}
