//! A sign-in with either protocol in one request (docs/opaque2-pq-spec.md 4.4 and 4.6): the app
//! never has to know, or ask, which protocol an account is on.

use super::attempts;
use super::auth::{check_email_len, identity_dto};
use super::guard;
use crate::dto::{
    SignInAnswerDto, SignInFinishRequest, SignInResponse, SignInStartRequest, SignInStartResponse,
    decode, decode_exact,
};
use crate::extract::{Body, Proof};
use crate::problem::Problem;
use crate::ratelimit::ip_key;
use crate::replay::Full;
use crate::signlog::signed_in_ids;
use crate::state::{Api, Crypto, Store};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use kemlock_app::ports::{Clock, TokenSigner};
use kemlock_app::sign_in::credential_id;
use kemlock_app::{
    AppError, FinishBothInput, Finished, MAX_OFFERED_EPOCHS, StartBothInput, b64url,
};
use kemlock_domain::Email;
use std::collections::BTreeSet;

/// The length of `opaque1`'s `CredentialRequest`.
const OPAQUE1_REQUEST_LEN: usize = 96;
/// The length of a finalization of either protocol, and of the device's MAC.
const PROOF_LEN: usize = 64;

/// The epochs asked about aren't the ones the server offers now.
fn keys_changed() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "sign-in-keys-changed",
        "The server's sign-in keys changed: try again",
    )
}

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> Api<S, P, K> {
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
        attempts::count_start(&api, &credential, proof.ip).await?;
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
    /// issued before the finalization and the device's MAC have both passed; the answer proves the
    /// server with `identity`.
    pub(crate) async fn handle_sign_in_finish(
        State(api): State<Self>,
        proof: Proof,
        body: Body,
    ) -> Result<Json<SignInResponse>, Problem> {
        let request: SignInFinishRequest = body.json()?;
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
        let attempt = attempts::begin_password_attempt(
            &api,
            "acct",
            &credential_id(&request.email),
            proof.ip,
        )
        .await?;
        let finished = api
            .sign_in()
            .finish_both(FinishBothInput {
                email: request.email,
                login_state,
                protocol: request.protocol,
                epoch: request.epoch,
                finalization,
                device_mac,
                device,
                jkt: proof.jkt,
            })
            .await;
        attempts::end_password_attempt(&api, &attempt, &finished).await;
        api.record_password_attempt(&finished, address, proof.ip, |finished: &Finished| {
            signed_in_ids(&finished.signed_in)
        })
        .await;
        let Finished {
            signed_in,
            identity,
        } = finished?;
        api.answer_sign_in(signed_in, Some(identity_dto(&identity)), proof.ip)
            .await
    }
}
