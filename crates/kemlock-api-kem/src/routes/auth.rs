//! Accounts and sign-in: prelogin, registration, OPAQUE login, the second step, refresh, TOTP.

use super::attempts;
use super::guard;
use super::new_device::announce;
use crate::device_proof::{self, DpopText};
use crate::dto::{
    EmailRequest, IdentityDto, KdfDto, MethodsResponse, Opaque2LoginFinishRequest,
    Opaque2LoginStartRequest, Opaque2LoginStartResponse, Opaque2RegisterFinishRequest,
    Opaque2RegisterStartRequest, Opaque2RegisterStartResponse, OpaqueFinishRequest,
    OpaqueStartRequest, OpaqueStartResponse, PreloginResponse, RecoveryCodeRequest,
    RecoveryCodeResponse, RefreshRequest, RegisterFinishRequest, RegisterFinishResponse,
    RegisterStartRequest, RegisterStartResponse, ServerKeyDto, SignInResponse, SsoOffer,
    TokenResponse, TotpConfirmRequest, TotpEnrolResponse, TwoFactorRequest, client_features,
    decode, decode_exact,
};
use crate::extract::{Authed, Body, ClientIp, Proof, RefreshProof, SecureConnection};
use crate::problem::{Problem, rate_limited};
use crate::ratelimit::ip_key;
use crate::replay::Full;
use crate::signlog::{signed_in_ids, token_ids};
use crate::routes::view::MaybeView;
use crate::state::{Api, Crypto, Store};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use kemlock_app::admin::StrongSignIn;
use kemlock_app::notices::{Notice, RecoveryCodeShownNotice};
use kemlock_app::ports::{Clock, TokenSigner, TwoFactorMethod, TwoFactorRepo, UserRepo};
use kemlock_app::sign_in::credential_id;
use kemlock_app::{
    AppError, Finished, IdentityProof, OpaqueFinishInput, OpaqueStartInput, RegisterInput,
    RegisterStartInput, SecondStepInput, SignedIn, TokenPair, b64url,
};
use kemlock_crypto::hash;
use kemlock_domain::{DeviceId, Email, SetupError, UserId};
use std::net::IpAddr;

/// Registering with a setup grant makes the first admin, so it needs the same secure connection
/// the setup code did (HTTPS, or a browser on this machine). Ordinary sign-ups are not held to it.
fn require_secure_for_setup(setup_grant: Option<&str>, secure: bool) -> Result<(), Problem> {
    if setup_grant.is_some() && !secure {
        return Err(AppError::Setup(SetupError::InsecureContext).into());
    }
    Ok(())
}

/// Refuses an email longer than any address can be, before anything is keyed or stored by it.
pub(super) fn check_email_len(email: &str) -> Result<(), Problem> {
    if email.len() > Email::MAX_LEN {
        return Err(Problem::bad_request("the email is too long"));
    }
    Ok(())
}

pub(super) fn identity_dto(identity: &IdentityProof) -> IdentityDto {
    IdentityDto {
        public_key: b64url::encode(&identity.public_key),
        mac: b64url::encode(&identity.mac),
    }
}

pub(super) fn method_name(method: TwoFactorMethod) -> &'static str {
    method.as_str()
}

pub(super) fn token_response(tokens: &TokenPair, now: i64) -> TokenResponse {
    TokenResponse {
        token_type: "DPoP".to_owned(),
        access_token: tokens.access_token.clone(),
        expires_in: (tokens.access_expires_at.unix_timestamp() - now).max(0),
        refresh_token: tokens.refresh_token.clone(),
        refresh_expires_in: (tokens.refresh_expires_at.unix_timestamp() - now).max(0),
        user_id: tokens.user.0,
        device_id: tokens.device.0,
        admin: tokens.admin,
        move_grant: None,
    }
}

/// No client signs in with `opaque2`, so no account is made with it or moved to it.
pub(crate) fn opaque2_not_offered() -> Problem {
    Problem::new(
        StatusCode::BAD_REQUEST,
        "opaque2-not-offered",
        "This server does not make accounts with this sign-in method",
    )
}

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> Api<S, P, K> {
    /// `POST /kem/v1/auth/prelogin`: the KDF settings and salt for an email.
    pub(crate) async fn handle_prelogin(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        body: Body,
    ) -> Result<Json<PreloginResponse>, Problem> {
        // Its own bucket on the sign-in limit, per address: asking about many emails is how one finds
        // the accounts whose settings are not the default, and a person asks once per sign-in.
        guard(
            &api.limits.sign_in,
            &format!("prelogin:{}", ip_key(ip)),
            api.now(),
        )?;
        let request: EmailRequest = body.json()?;
        // A sign-in is prepared from what a change that is still running leaves.
        api.settled_email(&request.email).await?;
        let info = api
            .prelogin()
            .execute_full(&request.email, api.crypto.active_epoch())
            .await?;
        let (server_kx1_public, server_kx1_sig, oprf_suite) =
            match api.crypto.opaque2_server_key(info.opaque_epoch) {
                Some((pk, sig, suite)) => {
                    (Some(b64url::encode(&pk)), Some(b64url::encode(&sig)), suite)
                }
                None => (None, None, 1),
            };
        let server_identity_public = api
            .crypto
            .server_sig2_public()
            .map(|pk| b64url::encode(&pk));
        // Whatever the setting, so that an account already on `opaque2` can always sign in.
        let server_keys = api
            .sign_in()
            .offered_epochs()
            .into_iter()
            .filter_map(|epoch| {
                let (public, signature, _) = api.crypto.opaque2_server_key(epoch)?;
                Some(ServerKeyDto {
                    epoch,
                    kx1_public: b64url::encode(&public),
                    signature: b64url::encode(&signature),
                })
            })
            .collect();
        Ok(Json(PreloginResponse {
            kdf: KdfDto::from_params(&info.kdf),
            secret_key_version: info.secret_key_version,
            opaque_epoch: info.opaque_epoch,
            auth_protocol_version: info.auth_protocol_version,
            oprf_suite,
            server_kx1_public,
            server_kx1_sig,
            server_identity_public,
            sign_in: 2,
            server_keys,
        }))
    }

    /// `POST /kem/v1/auth/methods`: the ways in for an email: the password, and `"sso"` when a
    /// provider is set up for the email's domain. The answer never depends on whether the account
    /// exists.
    pub(crate) async fn handle_methods(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        body: Body,
    ) -> Result<Json<MethodsResponse>, Problem> {
        // Each call reads the database, and needs no sign-in.
        guard(&api.limits.proof, &ip_key(ip), api.now())?;
        let request: EmailRequest = body.json()?;
        let mut methods = vec!["password".to_owned()];
        let sso = api
            .sign_in_methods()
            .sso_provider(&request.email)
            .await?
            .map(|provider_name| SsoOffer { provider_name });
        if sso.is_some() {
            methods.push("sso".to_owned());
        }
        Ok(Json(MethodsResponse { methods, sso }))
    }

    /// `POST /kem/v1/accounts/register/start`: OPAQUE registration, first message.
    pub(crate) async fn handle_register_start(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        SecureConnection(secure): SecureConnection,
        body: Body,
    ) -> Result<Json<RegisterStartResponse>, Problem> {
        guard(&api.limits.register, &ip_key(ip), api.now())?;
        let request: RegisterStartRequest = body.json()?;
        require_secure_for_setup(request.setup_grant.as_deref(), secure)?;
        let invitation = api
            .accept_invitation(&request.email, request.invite_token.as_deref())
            .await?;
        // Read before the start, so a change in between is refused at the finish.
        let opaque_epoch = api.crypto.active_epoch();
        let message = decode("request", &request.request)?;
        // The answer for an address that has an account tests one password of it.
        let credential = credential_id(&request.email);
        attempts::begin_guess(&api, &credential, ip)?;
        attempts::count_start(&api, &credential, None).await?;
        let response = api
            .register_for(&request.email, invitation.is_some())
            .start(RegisterStartInput {
                email: request.email,
                request: message,
                setup_grant: request.setup_grant,
            })
            .await;
        attempts::settle_guess(&api, &credential, ip, &response);
        let response = response?;
        Ok(Json(RegisterStartResponse {
            response: b64url::encode(&response),
            opaque_epoch,
        }))
    }

    /// `POST /kem/v1/accounts/register/finish`: stores the account. Rate limited per IP like the
    /// start, under a key of its own so a registration costs one try of each.
    pub(crate) async fn handle_register_finish(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        SecureConnection(secure): SecureConnection,
        body: Body,
    ) -> Result<(StatusCode, Json<RegisterFinishResponse>), Problem> {
        guard(
            &api.limits.register,
            &format!("finish:{}", ip_key(ip)),
            api.now(),
        )?;
        let request: RegisterFinishRequest = body.json()?;
        require_secure_for_setup(request.setup_grant.as_deref(), secure)?;
        let invitation = api
            .accept_invitation(&request.email, request.invite_token.as_deref())
            .await?;
        let invited = invitation.is_some();
        // "Verify the email of a new account": one made on a sign-up is held until the link mailed to
        // its address is opened. Not the first admin (made at setup), and not one that came by an
        // invitation, which was mailed to the address and so proved it. The hold is written in the
        // same transaction as the account, so there is no moment in which the account exists and
        // isn't held; the mail goes out afterwards, and a mail that fails leaves a held account whose
        // owner asks for a new link from the sign-in screen.
        let link = (api.live.signups_verify() && request.setup_grant.is_none() && !invited)
            .then(|| api.signup_verify().prepare());
        let address = Email::parse(&request.email).ok();
        let credential = credential_id(&request.email);
        // The account is made, and its invitation spent, whatever becomes of the request.
        api.clone()
            .to_its_end("sign-up", async move {
                let registered = api
                    .register_for(&request.email, invited)
                    .finish_with(
                        RegisterInput {
                            user: UserId(request.user_id),
                            email: request.email,
                            name: request.name,
                            sealed_secret_key: request
                                .sealed_secret_key
                                .as_deref()
                                .map(|sealed| decode("sealedSecretKey", sealed))
                                .transpose()?,
                            upload: decode("upload", &request.upload)?,
                            kdf: request.kdf.to_params()?,
                            public_bundle: decode("publicBundle", &request.public_bundle)?,
                            bundle_signature: decode("bundleSignature", &request.bundle_signature)?,
                            sealed_private_keys: decode(
                                "sealedPrivateKeys",
                                &request.sealed_private_keys,
                            )?,
                            wrapped_root_key: decode("wrappedRootKey", &request.wrapped_root_key)?,
                            setup_grant: request.setup_grant,
                            secret_key_version: request.secret_key_version,
                            opaque_epoch: request.opaque_epoch,
                        },
                        link.as_ref().map(|link| link.hold),
                    )
                    .await?;
                attempts::give_start_back(&api, &credential).await;
                let held = link.is_some();
                if let (Some(link), Some(address)) = (link, address) {
                    api.signup_verify().mail(&address, link.token).await;
                }
                // The account exists: the invitation is spent. A failure here leaves it pending,
                // which can't let anyone register again (the address is taken), so it is only
                // logged.
                if let Some(invitation) = invitation {
                    invitation.consume().await;
                }
                Ok::<_, Problem>((
                    StatusCode::CREATED,
                    Json(RegisterFinishResponse {
                        user_id: registered.user.0,
                        admin: registered.admin,
                        email_confirmation_required: held,
                    }),
                ))
            })
            .await
    }

    /// `POST /kem/v1/auth/opaque/start`: OPAQUE login, first message. Every password guess needs
    /// one of these, and only this: the answer already tells the client whether the password is
    /// right. So it is limited per IP, and counted per account and IP until a right password
    /// follows (10 in 15 minutes, then doubling delays). Never per account alone: anyone can start
    /// a login for any email, and would lock its owner out.
    pub(crate) async fn handle_opaque_start(
        State(api): State<Self>,
        proof: Proof,
        body: Body,
    ) -> Result<Json<OpaqueStartResponse>, Problem> {
        let request: OpaqueStartRequest = body.json()?;
        check_email_len(&request.email)?;
        guard(&api.limits.sign_in, &ip_key(proof.ip), api.now())?;
        let message = decode("request", &request.request)?;
        // Before anything is counted: an answer of "busy" costs nothing.
        api.settled_email(&request.email).await?;
        let credential = credential_id(&request.email);
        attempts::begin_guess(&api, &credential, proof.ip)?;
        attempts::count_start(&api, &credential, Some(&proof.jkt)).await?;
        // The login state is bound to the DPoP key that asks for it.
        let started = api
            .sign_in()
            .start(OpaqueStartInput {
                email: request.email,
                request: message,
                jkt: proof.jkt,
            })
            .await;
        attempts::settle_guess(&api, &credential, proof.ip, &started);
        let started = started?;
        Ok(Json(OpaqueStartResponse {
            response: b64url::encode(&started.response),
            login_state: b64url::encode(&started.login_state),
        }))
    }

    /// `POST /kem/v1/auth/opaque/finish`: OPAQUE login, last message, with a DPoP proof whose key
    /// the device and its tokens are bound to. A wrong password counts against the account as seen
    /// from the address that sent it (10 in 15 minutes, then doubling delays, reserved before the
    /// password is looked at), so a stranger sending wrong passwords for someone's email only
    /// locks themselves out; what all addresses add up to only slows the account by a few
    /// seconds, and a right password always gets in from an address that hasn't run out. A right
    /// one clears the counts.
    pub(crate) async fn handle_opaque_finish(
        State(api): State<Self>,
        proof: Proof,
        dpop: DpopText,
        body: Body,
    ) -> Result<Json<SignInResponse>, Problem> {
        let request: OpaqueFinishRequest = body.json()?;
        let second = device_proof::decoded(request.device_proof.as_ref())?;
        check_email_len(&request.email)?;
        let login_state = decode("loginState", &request.login_state)?;
        let finalization = decode("finalization", &request.finalization)?;
        let device = request.device.into_info()?;
        let address = Email::parse(&request.email).ok();
        // Only a genuine, fresh login state for this very email gets as far as being counted or
        // remembered, so made-up ones, and ones made for another account, spend nobody's
        // attempts and take no room.
        api.sign_in()
            .check_login_state_v1_for(&login_state, &request.email)?;
        // A change of the account's sign-in that is still running is waited out, so that this
        // answer holds. Before the login state is spent: an answer of "busy" costs nothing.
        api.settled_email(&request.email).await?;
        // A refused device proof costs no login state.
        let second_key = device_proof::at_sign_in(second.as_ref(), &dpop, &login_state)?;
        // A login state finishes once, whether the password was right or not, and is spent before
        // the request takes a place in the account's line: a replayed one costs nobody anything.
        match api.spend_open_state(proof.ip, &login_state, api.now()) {
            Ok(true) => {}
            Ok(false) => return Err(Problem::bad_request("the login state was already used")),
            Err(Full) => return Err(Problem::overloaded()),
        }
        // Wrong passwords count per account and source address, reserved before the password is
        // looked at: the name comes from the request, so a count on the name alone would let
        // anyone lock the owner out.
        let proven = api
            .sign_in()
            .proves_password(&login_state, &proof.jkt, &finalization, None);
        let attempt = attempts::begin_password_attempt(
            &api,
            "acct",
            &credential_id(&request.email),
            proof.ip,
            proven,
        )
        .await?;
        let mut sign_in = api.sign_in();
        sign_in.sessions.second_key = second_key;
        let finished = sign_in
            .finish(OpaqueFinishInput {
                email: request.email,
                login_state,
                finalization,
                device,
                jkt: proof.jkt,
            })
            .await;
        attempts::end_password_attempt(&api, &attempt, &finished).await;
        api.record_password_attempt(&finished, address, proof.ip, signed_in_ids)
            .await;
        api.answer_sign_in(finished?, None, None, proof.ip).await
    }

    /// After a password was looked at: the log row, and a new confirmation link for a new account
    /// whose password was right but whose address isn't confirmed, so the person isn't left with a
    /// mail that ran out.
    pub(super) async fn record_password_attempt<T>(
        &self,
        finished: &Result<T, AppError>,
        address: Option<Email>,
        ip: IpAddr,
        ids: fn(&T) -> (Option<UserId>, Option<DeviceId>),
    ) {
        if matches!(finished, Err(AppError::EmailNotConfirmed))
            && let Some(address) = address
            && let Err(error) = self.signup_verify().resend(&address).await
        {
            tracing::warn!(%error, "couldn't send a new link to confirm an address");
        }
        self.log_attempt(self.attempt("password", None, finished, ip, ids))
            .await;
    }

    /// What a password sign-in answers once its proof passed: tokens, or the challenge of a second
    /// step.
    pub(super) async fn answer_sign_in(
        &self,
        signed_in: SignedIn,
        identity: Option<IdentityDto>,
        move_grant: Option<Vec<u8>>,
        ip: IpAddr,
    ) -> Result<Json<SignInResponse>, Problem> {
        if let SignedIn::SecondStep(step) = &signed_in {
            // A challenge is sealed, not stored, so nothing counts the open ones: an account is
            // given only so many in a while, or whoever holds the password could pile them up
            // to guess codes on.
            let user = self.sign_in().challenge_user(&step.challenge)?;
            self.limits
                .challenges
                .check(&format!("challenges:{user}"), self.now())
                .map_err(rate_limited)?;
        }
        if let SignedIn::Tokens(tokens) = &signed_in {
            announce(self, tokens, ip).await;
        }
        let user = match &signed_in {
            SignedIn::Tokens(tokens) => tokens.user,
            SignedIn::SecondStep(step) => self.sign_in().challenge_user(&step.challenge)?,
        };
        // A move takes the account to the active epoch itself, so the hint to renew is left out
        // beside a grant, and here when the second step will bring one.
        let moves = match &signed_in {
            SignedIn::Tokens(_) => move_grant.is_some(),
            SignedIn::SecondStep(step) => {
                self.sign_in()
                    .move_due(&step.challenge, self.live.strong_sign_in())
                    .await
            }
        };
        let rekey_opaque_epoch = if moves {
            None
        } else {
            self.sign_in().needed_opaque_rekey(user).await?
        };
        let move_grant = move_grant.map(|grant| b64url::encode(&grant));
        Ok(Json(match signed_in {
            SignedIn::Tokens(tokens) => SignInResponse {
                status: "signed_in".to_owned(),
                tokens: Some(token_response(&tokens, self.now())),
                challenge: None,
                methods: None,
                rekey_opaque_epoch,
                identity,
                move_grant,
            },
            SignedIn::SecondStep(step) => SignInResponse {
                status: "two_factor_required".to_owned(),
                tokens: None,
                challenge: Some(b64url::encode(&step.challenge)),
                methods: Some(
                    step.methods
                        .into_iter()
                        .map(|m| method_name(m).to_owned())
                        .collect(),
                ),
                rekey_opaque_epoch,
                identity,
                move_grant: None,
            },
        }))
    }

    /// `POST /kem/v2/auth/register/start`: `opaque2` PQ registration, first message.
    pub(crate) async fn handle_opaque2_register_start(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        SecureConnection(secure): SecureConnection,
        body: Body,
    ) -> Result<Json<Opaque2RegisterStartResponse>, Problem> {
        if api.live.strong_sign_in() == StrongSignIn::Off {
            return Err(opaque2_not_offered());
        }
        guard(&api.limits.register, &ip_key(ip), api.now())?;
        let request: Opaque2RegisterStartRequest = body.json()?;
        require_secure_for_setup(request.setup_grant.as_deref(), secure)?;
        let invitation = api
            .accept_invitation(&request.email, request.invite_token.as_deref())
            .await?;
        let wire_req = request.wire_request(api.crypto.active_epoch())?;
        // The answer for an address that has an account tests one password of it.
        let credential = credential_id(&request.email);
        attempts::begin_guess(&api, &credential, ip)?;
        attempts::count_start(&api, &credential, None).await?;
        let started = api
            .register_for(&request.email, invitation.is_some())
            .start_v2(RegisterStartInput {
                email: request.email,
                request: wire_req,
                setup_grant: request.setup_grant,
            })
            .await;
        attempts::settle_guess(&api, &credential, ip, &started);
        let (epoch, response) = started?;
        let encoded = b64url::encode(&response);
        Ok(Json(Opaque2RegisterStartResponse {
            epoch,
            sealed_oprf_resp: encoded.clone(),
            response: encoded,
        }))
    }

    /// `POST /kem/v2/auth/register/finish`: stores an `opaque2` (`authProtocolVersion = 2`) account.
    pub(crate) async fn handle_opaque2_register_finish(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        SecureConnection(secure): SecureConnection,
        body: Body,
    ) -> Result<(StatusCode, Json<RegisterFinishResponse>), Problem> {
        if api.live.strong_sign_in() == StrongSignIn::Off {
            return Err(opaque2_not_offered());
        }
        guard(
            &api.limits.register,
            &format!("finish:{}", ip_key(ip)),
            api.now(),
        )?;
        let request: Opaque2RegisterFinishRequest = body.json()?;
        require_secure_for_setup(request.setup_grant.as_deref(), secure)?;
        let invitation = api
            .accept_invitation(&request.email, request.invite_token.as_deref())
            .await?;
        let invited = invitation.is_some();
        let upload = request.record_bytes()?;
        let link = (api.live.signups_verify() && request.setup_grant.is_none() && !invited)
            .then(|| api.signup_verify().prepare());
        let address = Email::parse(&request.email).ok();
        let credential = credential_id(&request.email);
        // The account is made, and its invitation spent, whatever becomes of the request.
        api.clone()
            .to_its_end("sign-up", async move {
                let registered = api
                    .register_for(&request.email, invited)
                    .finish_v2_with(
                        RegisterInput {
                            user: UserId(request.user_id),
                            email: request.email,
                            name: request.name,
                            sealed_secret_key: request
                                .sealed_secret_key
                                .as_deref()
                                .map(|sealed| decode("sealedSecretKey", sealed))
                                .transpose()?,
                            upload,
                            kdf: request.kdf.to_params()?,
                            public_bundle: decode("publicBundle", &request.public_bundle)?,
                            bundle_signature: decode("bundleSignature", &request.bundle_signature)?,
                            sealed_private_keys: decode(
                                "sealedPrivateKeys",
                                &request.sealed_private_keys,
                            )?,
                            wrapped_root_key: decode("wrappedRootKey", &request.wrapped_root_key)?,
                            setup_grant: request.setup_grant,
                            secret_key_version: request.secret_key_version,
                            opaque_epoch: request.opaque_epoch,
                        },
                        link.as_ref().map(|link| link.hold),
                    )
                    .await?;
                attempts::give_start_back(&api, &credential).await;
                let held = link.is_some();
                if let (Some(link), Some(address)) = (link, address) {
                    api.signup_verify().mail(&address, link.token).await;
                }
                if let Some(invitation) = invitation {
                    invitation.consume().await;
                }
                Ok::<_, Problem>((
                    StatusCode::CREATED,
                    Json(RegisterFinishResponse {
                        user_id: registered.user.0,
                        admin: registered.admin,
                        email_confirmation_required: held,
                    }),
                ))
            })
            .await
    }

    /// `POST /kem/v2/auth/login/start`: `opaque2` 3-KEM PQ login, first message.
    pub(crate) async fn handle_opaque2_login_start(
        State(api): State<Self>,
        proof: Proof,
        body: Body,
    ) -> Result<Json<Opaque2LoginStartResponse>, Problem> {
        let request: Opaque2LoginStartRequest = body.json()?;
        check_email_len(&request.email)?;
        guard(&api.limits.sign_in, &ip_key(proof.ip), api.now())?;
        let wire_req = request.wire_request(api.crypto.active_epoch())?;
        api.settled_email(&request.email).await?;
        let credential = credential_id(&request.email);
        attempts::begin_guess(&api, &credential, proof.ip)?;
        attempts::count_start(&api, &credential, Some(&proof.jkt)).await?;
        let started = api
            .sign_in()
            .start_v2(OpaqueStartInput {
                email: request.email,
                request: wire_req,
                jkt: proof.jkt,
            })
            .await;
        attempts::settle_guess(&api, &credential, proof.ip, &started);
        let started = started?;
        let resp = &started.response;
        if resp.len() != kemlock_crypto::opaque2::LOGIN_RESPONSE_LEN {
            return Err(AppError::Store("malformed opaque2 login response".to_owned()).into());
        }
        let server_nonce = b64url::encode(&resp[..32]);
        let ct_e = b64url::encode(&resp[32..1632]);
        let ct_c = b64url::encode(&resp[1632..3232]);
        let sealed_oprf_and_envelope = b64url::encode(&resp[3232..3544]);
        let server_mac = b64url::encode(&resp[3544..3608]);
        let state_b64 = b64url::encode(&started.login_state);
        Ok(Json(Opaque2LoginStartResponse {
            login_state_token: state_b64.clone(),
            login_state: state_b64,
            server_nonce,
            ct_e,
            ct_c,
            sealed_oprf_and_envelope,
            server_mac,
            response: b64url::encode(resp),
        }))
    }

    /// `POST /kem/v2/auth/login/finish`: `opaque2` 3-KEM PQ login, final message.
    pub(crate) async fn handle_opaque2_login_finish(
        State(api): State<Self>,
        proof: Proof,
        dpop: DpopText,
        body: Body,
    ) -> Result<Json<SignInResponse>, Problem> {
        let request: Opaque2LoginFinishRequest = body.json()?;
        let second = device_proof::decoded(request.device_proof.as_ref())?;
        check_email_len(&request.email)?;
        let login_state = request.state_bytes()?;
        let finalization = request.mac_bytes()?;
        let device_mac = decode_exact("deviceMac", &request.device_mac, 64)?;
        let device = request.device.into_info()?;
        let address = Email::parse(&request.email).ok();
        api.sign_in()
            .check_login_state_v2_for(&login_state, &request.email)?;
        api.settled_email(&request.email).await?;
        let second_key = device_proof::at_sign_in(second.as_ref(), &dpop, &login_state)?;
        match api.spend_open_state(proof.ip, &login_state, api.now()) {
            Ok(true) => {}
            Ok(false) => return Err(Problem::bad_request("the login state was already used")),
            Err(Full) => return Err(Problem::overloaded()),
        }
        let proven = api.sign_in().proves_password(
            &login_state,
            &proof.jkt,
            &finalization,
            Some(&device_mac),
        );
        let attempt = attempts::begin_password_attempt(
            &api,
            "acct",
            &credential_id(&request.email),
            proof.ip,
            proven,
        )
        .await?;
        let mut sign_in = api.sign_in();
        sign_in.sessions.second_key = second_key;
        let finished = sign_in
            .finish_v2(
                OpaqueFinishInput {
                    email: request.email,
                    login_state,
                    finalization,
                    device,
                    jkt: proof.jkt,
                },
                &device_mac,
            )
            .await;
        attempts::end_password_attempt(&api, &attempt, &finished).await;
        api.record_password_attempt(&finished, address, proof.ip, |finished: &Finished| {
            signed_in_ids(&finished.signed_in)
        })
        .await;
        // No move is offered here: only the sign-in with either protocol gives one.
        let Finished {
            signed_in,
            identity,
            ..
        } = finished?;
        api.answer_sign_in(signed_in, Some(identity_dto(&identity)), None, proof.ip)
            .await
    }

    /// `POST /kem/v1/auth/two-factor`: the second step, with the same DPoP key as the first.
    /// Limited per IP, per challenge and per account: a wrong code counts against the account
    /// (5 in 15 minutes, then doubling delays) however many challenges or addresses it uses.
    pub(crate) async fn handle_two_factor(
        State(api): State<Self>,
        proof: Proof,
        dpop: DpopText,
        body: Body,
    ) -> Result<Json<TokenResponse>, Problem> {
        let request: TwoFactorRequest = body.json()?;
        let second = device_proof::decoded(request.device_proof.as_ref())?;
        let challenge = decode("challenge", &request.challenge)?;
        let now = api.now();
        guard(&api.limits.sign_in, &ip_key(proof.ip), now)?;
        let digest = hash::sha256(&challenge);
        guard(
            &api.limits.sign_in,
            &format!("challenge:{}", b64url::encode(&digest[..12])),
            now,
        )?;
        let method = match request.method.as_str() {
            "totp" => TwoFactorMethod::Totp,
            _ => return Err(Problem::bad_request("method must be \"totp\"")),
        };
        // A genuine, fresh challenge names the account its codes count against. The attempt is
        // reserved before the code is looked at, so parallel guesses can't all get past the limit.
        let user = api.sign_in().challenge_user(&challenge)?;
        if api.challenge_consumed(&challenge, now) {
            return Err(AppError::ChallengeExpired.into());
        }
        api.settled(user).await?;
        // A refused device proof is no wrong try.
        let second_key = device_proof::at_sign_in(second.as_ref(), &dpop, &challenge)?;
        api.take_challenge(user, &challenge, now)?;
        if let Err(error) = attempts::reserve_second_step(&api, user, now).await {
            api.release_challenge(&challenge);
            return Err(error);
        }
        let mut sign_in = api.sign_in();
        sign_in.sessions.second_key = second_key;
        let finished = sign_in
            .second_step(SecondStepInput {
                challenge: challenge.clone(),
                method,
                code: request.code,
                jkt: proof.jkt.clone(),
            })
            .await;
        attempts::settle_second_step(&api, user, &finished).await;
        api.log_attempt(api.attempt("two-factor", Some(user), &finished, proof.ip, token_ids))
            .await;
        if finished.is_err() {
            api.release_challenge(&challenge);
        }
        let tokens = finished?;
        announce(&api, &tokens, proof.ip).await;
        let mut answer = token_response(&tokens, now);
        answer.move_grant = api.move_grant(&challenge, &proof.jkt).await;
        Ok(Json(answer))
    }

    /// `POST /kem/v1/auth/token`: refresh. The refresh token rotates at every use. The proof is
    /// remembered only once the refresh token has worked, so proofs that lead nowhere take no
    /// room in the replay sets and can't be used to fill them.
    pub(crate) async fn handle_token(
        State(api): State<Self>,
        proof: RefreshProof,
        dpop: DpopText,
        MaybeView(view): MaybeView,
        body: Body,
    ) -> Result<Json<TokenResponse>, Problem> {
        let request: RefreshRequest = body.json()?;
        if request.grant_type != "refresh_token" {
            return Err(Problem::bad_request("grantType must be \"refresh_token\""));
        }
        // Checked before the refresh token is used up.
        let features = client_features(request.client_features)?;
        let second = device_proof::decoded(request.device_proof.as_ref())?;
        let refreshed = api
            .refresh()
            .execute_proving(
                &request.refresh_token,
                &proof.jkt,
                features,
                device_proof::shown(second.as_ref(), &dpop),
            )
            .await;
        if let Ok(tokens) = &refreshed {
            // A proof raced to the same end is refused here, and the refresh token's rotation
            // already decides which of two refreshes with one token wins. It counts against the
            // refreshed account's share of the set, as a request's proof does (`extract.rs`), so
            // no number of devices can fill it for everybody else.
            let _ = api.dpop.record_for_account(
                &proof.pending,
                format!("user:{}", tokens.user).as_bytes(),
                api.now(),
            );
        }
        // A token that names no session says nothing about anyone, and anyone can make one up:
        // those are not logged.
        if !matches!(refreshed, Err(AppError::Unauthorized)) {
            api.log_attempt(api.attempt("refresh", None, &refreshed, proof.ip, token_ids))
                .await;
        }
        let tokens = refreshed?;
        if let Some(view) = view
            && view
                .is_replica_account(tokens.user)
                .await
                .map_err(|e| Problem::from(AppError::from(e)))?
            && !view
                .device_listed_by_every_home(tokens.user, tokens.device, &proof.jkt)
                .await
                .map_err(|e| Problem::from(AppError::from(e)))?
        {
            return Err(AppError::Unauthorized.into());
        }
        Ok(Json(token_response(&tokens, api.now())))
    }

    /// `POST /kem/v1/account/two-factor/totp`: starts a TOTP enrolment.
    pub(crate) async fn handle_totp_enrol(
        State(api): State<Self>,
        authed: Authed,
    ) -> Result<Json<TotpEnrolResponse>, Problem> {
        let enrolment = api.enrol_totp().execute(authed.actor.user).await?;
        Ok(Json(TotpEnrolResponse {
            secret: enrolment.secret,
            uri: enrolment.uri,
        }))
    }

    /// `POST /kem/v1/account/two-factor/totp/confirm`: enables it with a code from the app.
    pub(crate) async fn handle_totp_confirm(
        State(api): State<Self>,
        authed: Authed,
        body: Body,
    ) -> Result<StatusCode, Problem> {
        let request: TotpConfirmRequest = body.json()?;
        let now = api.now();
        guard(&api.limits.sign_in, &ip_key(authed.ip), now)?;
        guard(
            &api.limits.sign_in,
            &format!("totp:{}", authed.actor.user),
            now,
        )?;
        // Replacing a method that is on is refused before checking the code or spending a proof.
        super::two_step::refuse_if_on(&api, authed.actor.user, TwoFactorMethod::Totp).await?;
        // Check the code first so a wrong entry leaves the fresh proof usable on retry.
        let confirm = api.confirm_totp();
        let checked = confirm
            .check(authed.actor.user, &request.code)
            .await
            .map_err(Problem::from_code_check)?;
        // Beside another second step that is on, the recovery code proves it is the owner.
        super::two_step::require_proof_to_add_via_api(
            &api,
            &authed,
            authed.actor.user,
            Some(TwoFactorMethod::Totp),
            super::two_step::Adding::SecondStep,
            request.proof.as_ref(),
        )
        .await?;
        // The first second step an account turns on gives it a recovery code;
        // a code made before then (with the master password alone) is replaced.
        api.recovery_codes()
            .ensure_for_first_step(authed.actor.user)
            .await?;
        confirm.enable(checked).await?;
        super::two_step::announce_change(&api, &authed, "totp", true).await;
        Ok(StatusCode::NO_CONTENT)
    }

    /// `DELETE /kem/v1/account/two-factor/totp`: turns the authenticator app off, with a fresh
    /// proof of the owner (a code, the recovery code, a mailed code, a security key or the master
    /// password) as the other methods take.
    pub(crate) async fn handle_totp_off(
        State(api): State<Self>,
        authed: Authed,
        body: Body,
    ) -> Result<StatusCode, Problem> {
        let request: super::two_step::ProofRequest = body.json()?;
        let user = authed.actor.user;
        let now = api.now();
        guard(&api.limits.sign_in, &ip_key(authed.ip), now)?;
        guard(&api.limits.sign_in, &format!("totp:{user}"), now)?;
        // Nothing to turn off is said before the proof is spent.
        let enrolled =
            super::two_step::enrolled_at(&api, user, TwoFactorMethod::Totp).await?;
        super::two_step::require_proof_via_api(&api, &authed, user, &request.proof, true).await?;
        // The authenticator the proof was asked for, not one set up while it was checked.
        let removed = TwoFactorRepo::remove_enrolment(
            &api.store,
            user,
            TwoFactorMethod::Totp,
            enrolled,
        )
        .await
        .map_err(AppError::from)?;
        if !removed {
            return Err(AppError::NotFound.into());
        }
        super::two_step::announce_change(&api, &authed, "totp", false).await;
        Ok(StatusCode::NO_CONTENT)
    }

    /// `POST /kem/v1/account/two-factor/recovery-code`: the account's recovery code, for a signed-in
    /// device that proves it is the owner with a fresh proof that is not the recovery code (it
    /// proves removals and additions, so a session alone must not be able to read it): a code, a
    /// security key's answer or the master password, which is how an account with no mail and no
    /// second step proves it. An account with no code gets one made after the proof checks, so an
    /// owner can always have one.
    pub(crate) async fn handle_recovery_code(
        State(api): State<Self>,
        authed: Authed,
        body: Body,
    ) -> Result<Json<RecoveryCodeResponse>, Problem> {
        let request: RecoveryCodeRequest = if body.0.is_empty() {
            RecoveryCodeRequest::default()
        } else {
            body.json()?
        };
        let now = api.now();
        guard(&api.limits.sign_in, &ip_key(authed.ip), now)?;
        guard(
            &api.limits.sign_in,
            &format!("recovery-code:{}", authed.actor.user),
            now,
        )?;
        super::two_step::require_proof_for_recovery_code(
            &api,
            &authed,
            authed.actor.user,
            request.proof.as_ref(),
        )
        .await?;
        let mut code = api.recovery_codes().show(authed.actor.user).await?;
        let mut action = "account.recovery_code_shown";
        if code.is_none() {
            api.recovery_codes().ensure(authed.actor.user).await?;
            code = api.recovery_codes().show(authed.actor.user).await?;
            action = "account.recovery_code_made";
        }
        // The code is a proof that works without the owner's second step, so a read of it is on
        // the log, and the owner is mailed. A mail that can't be sent never fails the call.
        let sessions = api.sessions();
        sessions
            .record(action, authed.actor.user, Some(authed.actor.device))
            .await;
        if let Ok(Some(user)) = UserRepo::by_id(&api.store, authed.actor.user).await {
            api.hub
                .notices()
                .send(Notice::RecoveryCodeShown(RecoveryCodeShownNotice {
                    to: user.email,
                    at: Clock::now(&sessions.env),
                    made: action == "account.recovery_code_made",
                }))
                .await;
        }
        Ok(Json(RecoveryCodeResponse { code }))
    }
}
