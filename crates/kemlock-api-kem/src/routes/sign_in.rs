//! A sign-in with either protocol in one request (docs/opaque2-pq-spec.md 4.4 and 4.6): the app
//! never has to know, or ask, which protocol an account is on. And the move such a sign-in may
//! earn (4.10).

use super::attempts;
use super::auth::{check_email_len, identity_dto};
use super::guard;
use super::profile::record;
use crate::device_proof::{self, DpopText};
use crate::dto::{
    MoveCommitRequest, MoveProveRequest, MoveProveResponse, MoveStartRequest, MoveStartResponse,
    SignInAnswerDto, SignInFinishRequest, SignInResponse, SignInStartRequest, SignInStartResponse,
    decode, decode_exact,
};
use crate::extract::{Authed, Body, Proof};
use crate::problem::Problem;
use crate::ratelimit::ip_key;
use crate::replay::Full;
use crate::signlog::signed_in_ids;
use crate::state::{Api, Crypto, Store};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use kemlock_app::ports::TokenSigner;
use kemlock_app::sign_in::credential_id;
use kemlock_app::{
    AppError, FinishBothInput, Finished, MAX_OFFERED_EPOCHS, MoveOutcome, MoveProof,
    StartBothInput, b64url,
};
use kemlock_domain::{Email, Owner, UserId};
use std::collections::BTreeSet;

/// The length of `opaque1`'s `CredentialRequest`.
const OPAQUE1_REQUEST_LEN: usize = 96;
/// The length of a finalization of either protocol, and of the device's MAC.
const PROOF_LEN: usize = 64;
/// The lengths a move takes (docs/opaque2-pq-spec.md 4.2 and 4.10): `opaque2`'s registration
/// request, record and login request, and the wrap of the root key.
const REGISTRATION_REQUEST_LEN: usize = 1664;
const RECORD_LEN: usize = 1854;
const WRAPPED_ROOT_KEY_LEN: usize = 92;
const LOGIN_REQUEST_LEN: usize = 3296;

/// The epochs asked about aren't the ones the server offers now.
fn keys_changed() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "sign-in-keys-changed",
        "The server's sign-in keys changed: try again",
    )
}

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> Api<S, P, K> {
    /// The grant of a move to answer beside the tokens of the second step that finished
    /// `challenge`, for the key `jkt`.
    pub(super) async fn move_grant(&self, challenge: &[u8], jkt: &str) -> Option<String> {
        self.sign_in()
            .move_grant_after(challenge, jkt, self.live.strong_sign_in())
            .await
            .map(|grant| b64url::encode(&grant))
    }

    /// `POST /kem/v2/auth/sign-in/start`: a sign-in's first message for both protocols. One
    /// request is one password guess, however many exchanges it holds, and the answer has the
    /// same members and sizes, and takes the same work, for every address.
    pub(crate) async fn handle_sign_in_start(
        State(api): State<Self>,
        proof: Proof,
        body: Body,
    ) -> Result<Json<SignInStartResponse>, Problem> {
        let request: SignInStartRequest = body.json()?;
        check_email_len(&request.email)?;
        guard(&api.limits.sign_in, &ip_key(proof.ip), api.now())?;
        // Every part is read before any is compared, and all of it before anything is counted,
        // read or computed.
        let opaque1 = request
            .opaque1_request
            .as_deref()
            .map(|value| decode_exact("opaque1Request", value, OPAQUE1_REQUEST_LEN))
            .transpose()?;
        if request.attempts.is_empty() || request.attempts.len() > MAX_OFFERED_EPOCHS {
            return Err(Problem::bad_request(
                "attempts has one entry for each offered epoch, 1 to 8 of them",
            ));
        }
        let mut exchanges = Vec::with_capacity(request.attempts.len());
        let mut asked = BTreeSet::new();
        for attempt in &request.attempts {
            let wire = attempt.wire_request()?;
            if attempt.epoch == 0 || !asked.insert(attempt.epoch) {
                return Err(Problem::bad_request("an epoch is 0 or given twice"));
            }
            exchanges.push((attempt.epoch, wire));
        }
        let offered: BTreeSet<u32> = api.sign_in().offered_epochs().into_iter().collect();
        if asked != offered {
            return Err(keys_changed());
        }
        // Before anything is counted: an answer of "busy" costs nothing.
        api.settled_email(&request.email).await?;
        let credential = credential_id(&request.email);
        attempts::begin_guess(&api, &credential, proof.ip)?;
        attempts::count_start(&api, &credential, Some(&proof.jkt)).await?;
        let started = api
            .sign_in()
            .start_both(StartBothInput {
                email: request.email,
                opaque1,
                attempts: exchanges,
                jkt: proof.jkt,
            })
            .await;
        attempts::settle_guess(&api, &credential, proof.ip, &started);
        let started = started?;
        let answers = started
            .answers
            .iter()
            .map(|(epoch, response)| {
                SignInAnswerDto::from_wire(*epoch, response)
                    .ok_or_else(|| AppError::Store("malformed opaque2 login response".to_owned()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Json(SignInStartResponse {
            login_state: b64url::encode(&started.login_state),
            opaque1_response: started.opaque1.map(|response| b64url::encode(&response)),
            answers,
        }))
    }

    /// `POST /kem/v2/auth/sign-in/finish`: the last message of the exchange that fit. Nothing is
    /// issued before the finalization, the device's MAC and the device proof that was sent have
    /// all passed; the answer proves the server with `identity`.
    pub(crate) async fn handle_sign_in_finish(
        State(api): State<Self>,
        proof: Proof,
        dpop: DpopText,
        body: Body,
    ) -> Result<Json<SignInResponse>, Problem> {
        let request: SignInFinishRequest = body.json()?;
        let second = device_proof::decoded(request.device_proof.as_ref())?;
        check_email_len(&request.email)?;
        if !matches!((request.protocol, request.epoch), (1, None) | (2, Some(_))) {
            return Err(Problem::bad_request(
                "protocol is 1 with no epoch, or 2 with its epoch",
            ));
        }
        let login_state = decode("loginState", &request.login_state)?;
        let finalization = decode_exact("finalization", &request.finalization, PROOF_LEN)?;
        let device_mac = decode_exact("deviceMac", &request.device_mac, PROOF_LEN)?;
        let device = request.device.into_info()?;
        let address = Email::parse(&request.email).ok();
        api.sign_in()
            .check_both_state_for(&login_state, &request.email)?;
        api.settled_email(&request.email).await?;
        // A refused device proof costs no login state, and so earns no tokens and no move.
        let second_key = device_proof::at_sign_in(second.as_ref(), &dpop, &login_state)?;
        // Spent by the first finish that opens it, whatever becomes of that finish.
        match api.spend_open_state(proof.ip, &login_state, api.now()) {
            Ok(true) => {}
            Ok(false) => return Err(Problem::bad_request("the login state was already used")),
            Err(Full) => return Err(Problem::overloaded()),
        }
        api.sign_in().check_both_part(
            &login_state,
            &request.email,
            request.protocol,
            request.epoch,
        )?;
        let credential = credential_id(&request.email);
        let input = FinishBothInput {
            email: request.email,
            login_state,
            protocol: request.protocol,
            epoch: request.epoch,
            finalization,
            device_mac,
            device,
            jkt: proof.jkt,
            strong_sign_in: api.live.strong_sign_in(),
        };
        let proven = api.sign_in().proves_password_both(&input);
        let attempt =
            attempts::begin_password_attempt(&api, "acct", &credential, proof.ip, proven).await?;
        let mut sign_in = api.sign_in();
        sign_in.sessions.second_key = second_key;
        let finished = sign_in.finish_both(input).await;
        attempts::end_password_attempt(&api, &attempt, &finished).await;
        api.record_password_attempt(&finished, address, proof.ip, |finished: &Finished| {
            signed_in_ids(&finished.signed_in)
        })
        .await;
        let Finished {
            signed_in,
            identity,
            move_grant,
        } = finished?;
        api.answer_sign_in(
            signed_in,
            Some(identity_dto(&identity)),
            move_grant,
            proof.ip,
        )
        .await
    }

    /// Spends a grant or a ticket of a move: its first use, whatever becomes of it.
    fn spend_move(&self, user: UserId, value: &[u8]) -> Result<(), Problem> {
        match self.spend_state(user, value, self.now()) {
            Ok(true) => Ok(()),
            Ok(false) => Err(Problem::bad_request("the move can't go on")),
            Err(Full) => Err(Problem::overloaded()),
        }
    }

    /// `POST /kem/v2/account/sign-in/start`: registers a new password record for the account,
    /// for a device a password sign-in gave a `moveGrant`. Nothing is stored.
    pub(crate) async fn handle_move_start(
        State(api): State<Self>,
        authed: Authed,
        body: Body,
    ) -> Result<Json<MoveStartResponse>, Problem> {
        let request: MoveStartRequest = body.json()?;
        guard(&api.limits.proof, &ip_key(authed.ip), api.now())?;
        let grant = decode("grant", &request.grant)?;
        let registration = decode_exact("request", &request.request, REGISTRATION_REQUEST_LEN)?;
        let user = authed.actor.user;
        api.settled(user).await?;
        let opened = api.sign_in().open_move_grant(&grant, user, &authed.jkt)?;
        api.spend_move(user, &grant)?;
        let started = api
            .sign_in()
            .move_start(opened, &registration, api.live.strong_sign_in())
            .await?;
        Ok(Json(MoveStartResponse {
            epoch: started.epoch,
            response: b64url::encode(&started.response),
            ticket: b64url::encode(&started.ticket),
        }))
    }

    /// `POST /kem/v2/account/sign-in/prove`: answers a sign-in against the record the device
    /// uploads, so that it sees the new record open the wrap. Nothing is stored.
    pub(crate) async fn handle_move_prove(
        State(api): State<Self>,
        authed: Authed,
        body: Body,
    ) -> Result<Json<MoveProveResponse>, Problem> {
        let request: MoveProveRequest = body.json()?;
        guard(&api.limits.proof, &ip_key(authed.ip), api.now())?;
        let ticket = decode("ticket", &request.ticket)?;
        let proof = MoveProof {
            upload: decode_exact("upload", &request.upload, RECORD_LEN)?,
            wrapped_root_key: decode_exact(
                "wrappedRootKey",
                &request.wrapped_root_key,
                WRAPPED_ROOT_KEY_LEN,
            )?,
            key_version: request.key_version,
            login_request: decode_exact("loginRequest", &request.login_request, LOGIN_REQUEST_LEN)?,
            record_mac: decode_exact("recordMac", &request.record_mac, PROOF_LEN)?,
        };
        let user = authed.actor.user;
        api.settled(user).await?;
        let opened = api.sign_in().open_move_ticket(&ticket, user, &authed.jkt)?;
        api.spend_move(user, &ticket)?;
        let proved = api
            .sign_in()
            .move_prove(opened, proof, api.live.strong_sign_in())
            .await?;
        Ok(Json(MoveProveResponse {
            pending: b64url::encode(&proved.pending),
            login_response: b64url::encode(&proved.login_response),
        }))
    }

    /// `POST /kem/v2/account/sign-in/commit`: writes the new record and wrap, together. It may be
    /// sent again when its answer was lost.
    pub(crate) async fn handle_move_commit(
        State(api): State<Self>,
        authed: Authed,
        body: Body,
    ) -> Result<StatusCode, Problem> {
        let request: MoveCommitRequest = body.json()?;
        guard(&api.limits.proof, &ip_key(authed.ip), api.now())?;
        let pending = decode("pending", &request.pending)?;
        let finalization = decode_exact("finalization", &request.finalization, PROOF_LEN)?;
        let (user, device) = (authed.actor.user, authed.actor.device);
        // From the write on this runs to its end, whatever becomes of the request.
        api.clone()
            .writing_keys(user, "sign-in move", async move {
                let outcome = api
                    .sign_in()
                    .move_commit(user, &authed.jkt, &pending, &finalization)
                    .await?;
                match outcome {
                    MoveOutcome::Written => {
                        record(&api, user, Some(device), "account.sign_in_moved", None).await;
                        // Devices and replicas look again.
                        api.hub.wake(Owner::User(user));
                    }
                    MoveOutcome::AlreadyDone => {}
                    MoveOutcome::Refused => return Err(AppError::AccountChanged.into()),
                }
                Ok::<_, Problem>(StatusCode::NO_CONTENT)
            })
            .await
    }
}
