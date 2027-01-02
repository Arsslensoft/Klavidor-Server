//! Make a Send and change one.
//!
//! Both check the owner's space policies first: "Remove Send" refuses making or changing a Send,
//! and "Always show the sender's email" refuses one that hides it.

use super::ports::{SendPolicies, SendRepo, SendRules};
use super::{SendsConfig, SendsError, new_password, own_send, record};
use crate::authenticate::Actor;
use crate::platform::Platform;
use crate::ports::EventLog;
use crate::quota::check;
use kemlock_domain::BlobId;
use kemlock_domain::sends::{
    NewSend, PasswordChange, SendFormat, SendId, SendKind, SendOptions, SendRecord,
};

/// Refuses what the owner's policies forbid.
fn check_rules(rules: SendRules, hide_email: bool) -> Result<(), SendsError> {
    if rules.disabled {
        return Err(SendsError::Policy(
            "a policy of one of your spaces allows you only to delete an existing Send",
        ));
    }
    if rules.force_email && hide_email {
        return Err(SendsError::Policy(
            "a policy of one of your spaces requires Sends to show your email",
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub struct CreateSend<S, Q, V, E> {
    pub sends: S,
    pub policies: Q,
    pub events: V,
    pub env: E,
    pub config: SendsConfig,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateSendInput {
    pub send: NewSend,
    /// The value the client derived from the password, when the Send has one.
    pub password_proof: Option<Vec<u8>>,
    /// What the content's key is made from. Format 2 needs a password.
    pub format: SendFormat,
}

impl<S: SendRepo, Q: SendPolicies, V: EventLog, E: Platform> CreateSend<S, Q, V, E> {
    /// Makes the Send. A file Send is made without its bytes and stays closed until
    /// [`UploadSendFile`](super::UploadSendFile) lands them. `Duplicate` when the id is taken, or
    /// was by a Send that is gone.
    pub async fn execute(
        &self,
        actor: &Actor,
        input: CreateSendInput,
    ) -> Result<SendRecord, SendsError> {
        check_rules(
            self.policies.send_rules(actor.user).await?,
            input.send.options.hide_email,
        )?;
        if input.format == SendFormat::V2 && input.password_proof.is_none() {
            return Err(SendsError::Invalid("a format 2 Send needs a password"));
        }
        let password = input
            .password_proof
            .as_deref()
            .map(|proof| new_password(&self.env, proof, input.format))
            .transpose()?;
        if let Some((size, _)) = input.send.file {
            // What the account's file Sends hold already, in the bytes each announced.
            let used = if self.config.quota.is_some() {
                self.sends.file_send_total(actor.user).await?
            } else {
                0
            };
            check(self.config.quota, used, size).map_err(SendsError::Quota)?;
        }
        let now = self.env.now();
        let blob = input
            .send
            .file
            .is_some()
            .then(|| BlobId::from_bytes(self.env.bytes::<16>()));
        let send = SendRecord::create(
            input.send,
            actor.user,
            password,
            blob,
            self.config.limits,
            now,
        )?;
        // The check above refuses early. This one is the one that holds: the sum and the insert
        // are one step, so Sends made together can't all pass it.
        // The sealed key begins with the key version it was made for (docs/crypto.md, "Sends"): the
        // store refuses it under the owner's lock when the account has replaced its keys since.
        let key_version = send
            .sealed_key
            .first_chunk::<4>()
            .map(|prefix| u32::from_be_bytes(*prefix));
        self.sends
            .add_send_within_quota_at(&send, self.config.quota, key_version)
            .await?
            .map_err(SendsError::Quota)?;
        record(&self.events, actor, "send.create", send.id, now).await;
        Ok(send)
    }
}

#[derive(Debug)]
pub struct UpdateSend<S, Q, V, E> {
    pub sends: S,
    pub policies: Q,
    pub events: V,
    pub env: E,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSendInput {
    pub meta: Vec<u8>,
    /// New content, for a note.
    pub payload: Option<Vec<u8>>,
    pub options: SendOptions,
    /// `None` keeps the password, `Some(None)` removes it, `Some(Some(proof))` sets it.
    pub password_proof: Option<Option<Vec<u8>>>,
    /// What the content's key is made from after the change; `None` is format 1 with a new
    /// password. A change of the password of a format 2 Send must say it.
    pub format: Option<SendFormat>,
}

impl<S: SendRepo, Q: SendPolicies, V: EventLog, E: Platform> UpdateSend<S, Q, V, E> {
    /// Applies the owner's change. The Send's key, file and view count never change.
    pub async fn execute(
        &self,
        actor: &Actor,
        id: SendId,
        input: UpdateSendInput,
    ) -> Result<SendRecord, SendsError> {
        self.execute_at(actor, id, input, None).await
    }

    /// [`execute`](UpdateSend::execute) for a change whose sealed parts the client made for
    /// `key_version`: the store refuses it when the account has replaced its keys since. A client
    /// that doesn't say passes `None`, and nothing is checked.
    pub async fn execute_at(
        &self,
        actor: &Actor,
        id: SendId,
        input: UpdateSendInput,
        key_version: Option<u32>,
    ) -> Result<SendRecord, SendsError> {
        let mut send = own_send(&self.sends, actor, id).await?;
        check_rules(
            self.policies.send_rules(actor.user).await?,
            input.options.hide_email,
        )?;
        if input.password_proof.is_some()
            && send.format() == SendFormat::V2
            && input.format.is_none()
            && send.kind == SendKind::Text
        {
            return Err(SendsError::Invalid(
                "say the format of the new content with the password change",
            ));
        }
        // What the Send is after the change, which a `format` given alone can't alter.
        let after = match &input.password_proof {
            None => send.format(),
            Some(None) => SendFormat::V1,
            Some(Some(_)) => input.format.unwrap_or_default(),
        };
        if input.format.is_some_and(|format| format != after) {
            return Err(SendsError::Invalid("the format changes with the password"));
        }
        let password = match input.password_proof {
            None => PasswordChange::Keep,
            Some(None) => PasswordChange::Remove,
            Some(Some(proof)) => PasswordChange::Set(new_password(&self.env, &proof, after)?),
        };
        let now = self.env.now();
        send.revise(input.meta, input.payload, input.options, password, now)?;
        self.sends.update_send_at(&send, key_version).await?;
        record(&self.events, actor, "send.update", send.id, now).await;
        Ok(send)
    }
}
