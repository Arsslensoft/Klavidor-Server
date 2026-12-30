//! What the admin routes need beyond the Klavidor API's own state: the admin repositories, the
//! space and SSO stores, DNS, mail and the environment, wired once by the server.

use kemlock_api_kem::{Api, Crypto, Store};
use kemlock_app::admin::{
    AccountErasure, AccountReport, AdminError, AdminRepos, AdminSpaces, AdminUsers, Audit,
    Compliance, CustomFields, EnvSettings, EventLogView, Mailer, Overview, PasskeyStepper,
    PushRelayControl, Settings, SsoAdmin, StepUp,
};
use kemlock_app::ports::TokenSigner;
use kemlock_app::spaces::{SpaceErasure, SpaceRepo};
use kemlock_app::sso::{SsoRepos, TxtLookup};
use std::sync::Arc;

/// The ports of the admin routes. `R` holds the admin repositories (`SqlStore` implements them
/// all), `Sp` the spaces, `So` the SSO settings and domains, `D` the DNS lookup for domain proofs
/// and `M` the mailer. A server wires `SqlStore` into the first three.
pub struct AdminRuntime<R, Sp, So, D, M> {
    pub repos: R,
    pub spaces: Sp,
    pub sso: So,
    pub dns: D,
    pub mail: M,
    /// The process environment as the settings screen reads it.
    pub env: Arc<dyn EnvSettings>,
    /// Called after settings are saved, so the server can re-read them at once instead of at its
    /// next poll.
    pub settings_saved: Option<SettingsSaved>,
    /// The passkey step-up, when the server has a WebAuthn relying party. Without it the passkey
    /// routes answer that they are not set up.
    pub passkeys: Option<Arc<dyn PasskeyStepper>>,
    /// Klavidor's push relay, when the server has one to turn on and off (see
    /// [`AdminRuntime::with_push_relay`]).
    pub push_relay: Option<Arc<dyn PushRelayControl>>,
    /// What deletes an account for an admin: privacy's whole erasure (see
    /// [`AdminRuntime::with_account_erasure`]).
    pub erasure: Option<Arc<dyn AccountErasure>>,
    /// What deletes a space for an admin (see [`AdminRuntime::with_space_erasure`]).
    pub space_erasure: Option<Arc<dyn SpaceErasure>>,
    /// The data folder the server runs in, shown by `/admin/v1/server-address` (see
    /// [`AdminRuntime::with_data_folder`]).
    pub data_folder: Option<String>,
    /// `KEMLOCK_SSO_ALLOW_PRIVATE`: permits private / loopback SSO issuer addresses.
    pub sso_allow_private: bool,
}

impl<R, Sp, So, D, M> AdminRuntime<R, Sp, So, D, M> {
    pub fn new(
        repos: R,
        spaces: Sp,
        sso: So,
        dns: D,
        mail: M,
        env: impl EnvSettings + 'static,
    ) -> Self {
        AdminRuntime {
            repos,
            spaces,
            sso,
            dns,
            mail,
            env: Arc::new(env),
            settings_saved: None,
            passkeys: None,
            push_relay: None,
            erasure: None,
            space_erasure: None,
            data_folder: None,
            sso_allow_private: false,
        }
    }

    /// Permits private / loopback SSO issuer addresses (`KEMLOCK_SSO_ALLOW_PRIVATE`).
    #[must_use]
    pub fn with_sso_allow_private(mut self, allow: bool) -> Self {
        self.sso_allow_private = allow;
        self
    }

    /// Tells the console which data folder the server uses, which only the environment sets.
    #[must_use]
    pub fn with_data_folder(mut self, folder: impl Into<String>) -> Self {
        self.data_folder = Some(folder.into());
        self
    }

    /// Sets what deletes an account for an admin: `kemlock_app::privacy::EraseAccount`, which takes
    /// the account's items, files, Sends, sign-in log and federated copies with it. Without one the
    /// delete route answers that deleting isn't set up, rather than leave those behind.
    #[must_use]
    pub fn with_account_erasure(mut self, erasure: Arc<dyn AccountErasure>) -> Self {
        self.erasure = Some(erasure);
        self
    }

    /// Sets what deletes a space for an admin: `kemlock_app::spaces::DeleteSpace`, which takes the
    /// space's items, files and federated copies with it. Without one the delete route answers
    /// that deleting spaces isn't set up.
    #[must_use]
    pub fn with_space_erasure(mut self, erasure: Arc<dyn SpaceErasure>) -> Self {
        self.space_erasure = Some(erasure);
        self
    }

    /// Lets the console turn Klavidor's push relay on and off and show where it stands
    /// (`/admin/v1/push-relay`). Without it those routes answer 409.
    #[must_use]
    pub fn with_push_relay(mut self, relay: Arc<dyn PushRelayControl>) -> Self {
        self.push_relay = Some(relay);
        self
    }
}

/// What the server runs after the console saves settings.
pub type SettingsSaved = Arc<dyn Fn() + Send + Sync>;

impl<R, Sp, So, D, M> AdminRuntime<R, Sp, So, D, M> {
    /// Lets an admin step up with a passkey (see `kemlock_app::admin::PasskeyStepUp`).
    #[must_use]
    pub fn with_passkeys(mut self, stepper: Arc<dyn PasskeyStepper>) -> Self {
        self.passkeys = Some(stepper);
        self
    }

    /// Runs `hook` after each save of the settings (the server nudges its settings watcher).
    #[must_use]
    pub fn on_settings_saved(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.settings_saved = Some(Arc::new(hook));
        self
    }
}

impl<R, Sp, So, D, M> std::fmt::Debug for AdminRuntime<R, Sp, So, D, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminRuntime").finish_non_exhaustive()
    }
}

/// The router's state: the Klavidor API's and the admin runtime.
pub(crate) struct Env<S, P, K, R, Sp, So, D, M> {
    pub(crate) api: Api<S, P, K>,
    pub(crate) rt: Arc<AdminRuntime<R, Sp, So, D, M>>,
}

impl<S, P, K, R, Sp, So, D, M> Clone for Env<S, P, K, R, Sp, So, D, M> {
    fn clone(&self) -> Self {
        Env {
            api: self.api.clone(),
            rt: Arc::clone(&self.rt),
        }
    }
}

impl<S, P, K, R, Sp, So, D, M> Env<S, P, K, R, Sp, So, D, M>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: AdminRepos,
    Sp: SpaceRepo + Clone + 'static,
    So: SsoRepos,
    D: TxtLookup + Clone + 'static,
    M: Mailer + Clone + 'static,
{
    pub(crate) fn step_up(&self) -> StepUp<S, S, P, P, P, P> {
        let api = &self.api;
        StepUp {
            users: api.store.clone(),
            two_factor: api.store.clone(),
            auth: api.crypto.clone(),
            seal: api.crypto.clone(),
            totp: api.crypto.clone(),
            env: api.crypto.clone(),
        }
    }

    /// The passkey step-up, or "not set up" when the server has no relying party.
    pub(crate) fn passkey_stepper(&self) -> Result<Arc<dyn PasskeyStepper>, AdminError> {
        self.rt.passkeys.clone().ok_or(AdminError::NotConfigured(
            "passkeys aren't set up on this server",
        ))
    }

    pub(crate) fn users(&self) -> AdminUsers<S, R, M, P> {
        AdminUsers {
            store: self.api.store.clone(),
            repos: self.rt.repos.clone(),
            mail: self.rt.mail.clone(),
            env: self.api.crypto.clone(),
            domain: self.api.config.domain.clone(),
            erasure: self.rt.erasure.clone(),
        }
    }

    pub(crate) fn spaces(&self) -> AdminSpaces<Sp, R, M, P> {
        AdminSpaces {
            spaces: self.rt.spaces.clone(),
            repos: self.rt.repos.clone(),
            mail: self.rt.mail.clone(),
            clock: self.api.crypto.clone(),
        }
    }

    pub(crate) fn settings(&self) -> Settings<R, P, Arc<dyn EnvSettings>> {
        Settings {
            repo: self.rt.repos.clone(),
            seal: self.api.crypto.clone(),
            env: Arc::clone(&self.rt.env),
        }
    }

    pub(crate) fn sso_admin(&self) -> SsoAdmin<So, D, R, M, P> {
        SsoAdmin {
            sso: self.rt.sso.clone(),
            dns: self.rt.dns.clone(),
            repos: self.rt.repos.clone(),
            mail: self.rt.mail.clone(),
            env: self.api.crypto.clone(),
            domain: self.api.config.domain.clone(),
            allow_private: self.rt.sso_allow_private,
        }
    }

    pub(crate) fn compliance(&self) -> Compliance<R, M, P> {
        Compliance {
            repos: self.rt.repos.clone(),
            mail: self.rt.mail.clone(),
            env: self.api.crypto.clone(),
        }
    }

    pub(crate) fn custom_fields(&self) -> CustomFields<R, M, P> {
        CustomFields {
            repos: self.rt.repos.clone(),
            mail: self.rt.mail.clone(),
            clock: self.api.crypto.clone(),
        }
    }

    pub(crate) fn overview_case(&self) -> Overview<R, M, P> {
        Overview {
            repos: self.rt.repos.clone(),
            mail: self.rt.mail.clone(),
            clock: self.api.crypto.clone(),
        }
    }

    pub(crate) fn accounts(&self) -> AccountReport<R, P> {
        AccountReport {
            repos: self.rt.repos.clone(),
            clock: self.api.crypto.clone(),
        }
    }

    pub(crate) fn events(&self) -> EventLogView<R> {
        EventLogView {
            events: self.rt.repos.clone(),
        }
    }

    /// Seconds since the Unix epoch, from the platform clock.
    pub(crate) fn now(&self) -> i64 {
        self.api.crypto.now().unix_timestamp()
    }
}

impl<S, P, K, R, Sp, So, D, M> Env<S, P, K, R, Sp, So, D, M>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: AdminRepos,
    M: Mailer + Clone + 'static,
{
    /// The audit step for writes that no use case audits itself (settings, an export).
    pub(crate) fn audit(&self) -> Audit<R, R, M, P> {
        Audit {
            events: self.rt.repos.clone(),
            users: self.rt.repos.clone(),
            mail: self.rt.mail.clone(),
            clock: self.api.crypto.clone(),
        }
    }
}
