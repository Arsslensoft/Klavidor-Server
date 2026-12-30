//! `DELETE /kem/v1/spaces/{id}`: a confirmed Owner deletes a space for everyone, for good.
//!
//! The body is the account deletion's: the Owner proves who they are again, as
//! [`owner_proof`](super::reauth::owner_proof) says, so a stolen access token alone deletes
//! nothing. Who may delete is answered first, so nothing is spent by someone who may not. A space
//! whose keys wait for replacement is deleted like any other, and so is one with a chain.
//!
//! The deletion needs the files beside the space store, which the spaces router does not hold, so
//! it has a router of its own, merged beside that one. Its OpenAPI entry is with the spaces'.

use super::account::EraseRequest;
use super::spaces::space_id;
use crate::extract::{Authed, Body, DPOP_NONCE};
use crate::problem::Problem;
use crate::state::{Api, Crypto, Store};
use axum::Router;
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::delete;
use kemlock_app::AppError;
use kemlock_app::ports::{TokenSigner, UserRepo};
use kemlock_app::privacy::ErasureFiles;
use kemlock_app::spaces::{DeleteSpace, SpaceRemoval, SpaceRepo, SpacesError};
use kemlock_domain::Owner;

struct Env<S, P, K, R, F> {
    api: Api<S, P, K>,
    spaces: R,
    files: F,
}

impl<S, P, K, R: Clone, F: Clone> Clone for Env<S, P, K, R, F> {
    fn clone(&self) -> Self {
        Env {
            api: self.api.clone(),
            spaces: self.spaces.clone(),
            files: self.files.clone(),
        }
    }
}

/// An authenticated request: `Authed`, extracted from this router's state.
struct Caller(Authed);

impl<S, P, K, R, F> FromRequestParts<Env<S, P, K, R, F>> for Caller
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + SpaceRemoval + Clone + 'static,
    F: ErasureFiles + Clone + 'static,
{
    type Rejection = Problem;

    async fn from_request_parts(
        parts: &mut Parts,
        env: &Env<S, P, K, R, F>,
    ) -> Result<Self, Problem> {
        Authed::from_request_parts(parts, &env.api)
            .await
            .map(Caller)
    }
}

/// `DELETE /kem/v1/spaces/{id}`.
async fn delete_space<S, P, K, R, F>(
    State(env): State<Env<S, P, K, R, F>>,
    caller: Caller,
    Path(id): Path<String>,
    body: Body,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + SpaceRemoval + Clone + 'static,
    F: ErasureFiles + Clone + 'static,
{
    let api = &env.api;
    let space = space_id(&id)?;
    let request: EraseRequest = body.json()?;
    let actor = caller.0.actor;
    let deleting = DeleteSpace {
        spaces: env.spaces.clone(),
        files: env.files.clone(),
        events: api.store.clone(),
        clock: api.crypto.clone(),
    };
    // Someone outside the space, or no Owner of it, is told so before anything is spent.
    deleting.may_delete(&actor, space).await?;
    let user = UserRepo::by_id(&api.store, actor.user)
        .await
        .map_err(AppError::from)?
        .ok_or_else(|| Problem::from(AppError::Unauthorized))?;
    super::reauth::owner_proof(
        api,
        &caller.0,
        &user,
        request.login_state.as_deref(),
        request.finalization.as_deref(),
        request.proof.as_ref(),
        "a fresh proof is needed beside the password to delete a space with a second step",
    )
    .await?
    .spend(api, &caller.0, &user)
    .await?;

    // To its end even if the request is dropped: the rows go in one transaction, and the files,
    // the event and the wake-ups follow it.
    let hub = api.hub.clone();
    api.background
        .finish_for_request("space deletion", async move {
            let members = deleting.execute(&actor, space).await?;
            hub.wake(Owner::Space(space));
            for member in members {
                hub.wake(Owner::User(member));
            }
            Ok::<(), SpacesError>(())
        })
        .await
        .ok_or_else(|| AppError::Store("the deletion stopped".to_owned()))??;
    Ok(StatusCode::NO_CONTENT)
}

/// Every response carries the current DPoP nonce, as the main router's do.
async fn nonce_header<S, P, K, R, F>(
    State(env): State<Env<S, P, K, R, F>>,
    request: Request,
    next: Next,
) -> Response
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + SpaceRemoval + Clone + 'static,
    F: ErasureFiles + Clone + 'static,
{
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&env.api.dpop.current_nonce(env.api.now())) {
        response.headers_mut().insert(DPOP_NONCE, value);
    }
    response
}

/// The route that deletes a space. Merge it beside [`crate::spaces_router`]; it has no fallback.
pub fn router<S, P, K, R, F>(api: Api<S, P, K>, spaces: R, files: F) -> Router
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + SpaceRemoval + Clone + 'static,
    F: ErasureFiles + Clone + 'static,
{
    let env = Env { api, spaces, files };
    Router::new()
        .route("/kem/v1/spaces/{id}", delete(delete_space::<S, P, K, R, F>))
        .layer(middleware::from_fn_with_state(
            env.clone(),
            nonce_header::<S, P, K, R, F>,
        ))
        .with_state(env)
}
