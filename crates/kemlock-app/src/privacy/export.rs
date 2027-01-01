//! Export account: the server's record of one account as JSON, plus its encrypted vault as stored
//! (GDPR Art. 15, CCPA right to know). The web vault's "Download my data" and the admin console's
//! export for a request run this same use case.
//!
//! The document holds the profile, the devices, the sign-in log, the events whose actor is the
//! account, its place in spaces, its two-step methods (without secrets) and every item of its own
//! vault with its ciphertext and wrapped item key, exactly as the server keeps them. The server
//! can't read inside the vault, so nothing is decrypted or searched. The OPAQUE record and the
//! sealed two-step secrets are left out: they are verifiers the server uses, not data the person
//! gave it.

use super::Requester;
use super::ports::{AccountData, PrivacyLog};
use crate::b64url;
use crate::error::AppError;
use crate::ports::{Clock, Event, UserRepo};
use kemlock_domain::{Item, UserId};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The format name inside the document, for whoever reads it later.
pub const EXPORT_FORMAT: &str = "kemlock-account-export/1";

const VAULT_NOTE: &str =
    "Items are sealed on your devices; the server holds only this ciphertext and cannot read it.";

/// The closing of an export written piece by piece, after its last vault item.
pub const EXPORT_CLOSING: &str = "]}}";

/// One vault item as the export lists it.
pub fn export_item(item: &Item) -> Value {
    json!({
        "id": item.id.to_string(),
        "kind": item.kind.as_str(),
        "format": item.format.as_str(),
        "revision": item.revision.0,
        "keyVersion": item.key_version,
        "ciphertext": item.ciphertext.as_deref().map(b64url::encode),
        "itemKey": item.item_key.as_deref().map(b64url::encode),
        "deletedAt": iso_opt(item.deleted_at),
        "updatedAt": iso(item.updated_at),
    })
}

/// Everything of an export but the vault's items, which [`AccountData::vault_page`] gives a few at
/// a time.
#[derive(Clone, Debug, PartialEq)]
pub struct ExportHead {
    document: Value,
    pub file_name: String,
}

impl ExportHead {
    /// The document's text up to its first vault item. The items follow, each the text of an
    /// [`export_item`], with commas between them, then [`EXPORT_CLOSING`].
    pub fn opening(&self) -> String {
        let mut text = self.document.to_string();
        // The document is an object with fields: the vault goes in before its closing brace.
        text.pop();
        text.push_str(",\"vault\":{\"note\":");
        text.push_str(&Value::from(VAULT_NOTE).to_string());
        text.push_str(",\"items\":[");
        text
    }
}

/// The export document and a file name to offer it under.
#[derive(Clone, Debug, PartialEq)]
pub struct AccountExport {
    pub document: Value,
    pub file_name: String,
}

impl AccountExport {
    /// The document as indented JSON text.
    pub fn to_json_string(&self) -> String {
        serde_json::to_string_pretty(&self.document).unwrap_or_default()
    }
}

pub(crate) fn iso(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_default()
}

fn iso_opt(time: Option<OffsetDateTime>) -> Value {
    time.map_or(Value::Null, |t| Value::String(iso(t)))
}

#[derive(Debug)]
pub struct ExportAccount<U, D, L, C> {
    pub users: U,
    pub data: D,
    pub log: L,
    pub clock: C,
}

impl<U: UserRepo, D: AccountData, L: PrivacyLog, C: Clock> ExportAccount<U, D, L, C> {
    /// Collects the record of `user`, the whole vault with it. `requested_by` is the account
    /// itself or the admin acting on its request; either way the export is written to the event
    /// log.
    pub async fn execute(
        &self,
        user: UserId,
        requested_by: Requester,
    ) -> Result<AccountExport, AppError> {
        let ExportHead {
            mut document,
            file_name,
        } = self.begin(user, requested_by).await?;
        let vault = self.data.vault(user).await?;
        document["vault"] = json!({
            "note": VAULT_NOTE,
            "items": vault.iter().map(export_item).collect::<Vec<_>>(),
        });
        Ok(AccountExport {
            document,
            file_name,
        })
    }

    /// [`execute`](ExportAccount::execute) without the vault's items, for a caller that writes
    /// them a few at a time.
    pub async fn begin(
        &self,
        user: UserId,
        requested_by: Requester,
    ) -> Result<ExportHead, AppError> {
        let account = self.users.by_id(user).await?.ok_or(AppError::NotFound)?;
        let now = self.clock.now();

        let devices = self.data.devices(user).await?;
        let memberships = self.data.memberships(user).await?;
        let two_factor = self.data.two_factor(user).await?;
        let events = self.log.events_of(user).await?;
        let sign_ins = self.log.sign_ins_of(user).await?;

        let document = json!({
            "format": EXPORT_FORMAT,
            "exportedAt": iso(now),
            "account": {
                "id": account.id.to_string(),
                "email": account.email.as_str(),
                "name": account.name,
                "role": serde_json::to_value(account.role).unwrap_or(Value::Null),
                "kdf": {
                    "memoryKib": account.kdf.memory_kib,
                    "iterations": account.kdf.iterations,
                    "parallelism": account.kdf.parallelism,
                    "salt": b64url::encode(&account.kdf.salt),
                },
                "keyVersion": account.key_version,
                "wrappedRootKey": b64url::encode(&account.wrapped_root_key),
                "publicBundle": b64url::encode(&account.public_bundle),
                "bundleSignature": b64url::encode(&account.bundle_signature),
                "sealedPrivateKeys": b64url::encode(&account.sealed_private_keys),
                "createdAt": iso(account.created_at),
                "updatedAt": iso(account.updated_at),
            },
            "devices": devices.iter().map(|d| json!({
                "id": d.id.to_string(),
                "name": d.name,
                "kind": serde_json::to_value(d.kind).unwrap_or(Value::Null),
                "createdAt": iso(d.created_at),
                "lastSeenAt": iso(d.last_seen_at),
                "clientFeatures": d.client_features,
            })).collect::<Vec<_>>(),
            "twoFactor": two_factor.iter().map(|t| json!({
                "method": t.method,
                "enabled": t.enabled,
                "createdAt": iso(t.created_at),
            })).collect::<Vec<_>>(),
            "signIns": sign_ins.iter().map(|s| json!({
                "at": iso(s.at),
                "method": s.method,
                "outcome": s.outcome.as_str(),
                "device": s.device.map(|d| d.to_string()),
                "ip": s.ip,
            })).collect::<Vec<_>>(),
            "events": events.iter().map(|e| json!({
                "at": iso(e.at),
                "action": e.action,
                "target": e.target,
                "device": e.device.map(|d| d.to_string()),
                "ip": e.ip,
            })).collect::<Vec<_>>(),
            "spaces": memberships.iter().map(|m| json!({
                "space": m.space.to_string(),
                "role": m.role.as_str(),
                "state": m.state.as_str(),
                "invitedAt": iso(m.invited_at),
                "acceptedAt": iso_opt(m.accepted_at),
                "revokedAt": iso_opt(m.revoked_at),
                "keyVersion": m.key_version,
                "sealedSpaceKey": m.sealed_space_key.as_deref().map(b64url::encode),
            })).collect::<Vec<_>>(),
        });

        let (actor, target) = match requested_by {
            Requester::Account => (user, None),
            Requester::Admin(admin) => (admin, Some(user.to_string())),
            // The retention job never exports; if it ever did, the log names the account.
            Requester::Retention => (user, None),
        };
        // The export has happened; a log that can't be written must not take it back.
        let event = Event {
            actor: Some(actor),
            device: None,
            action: "account.export",
            target,
            at: now,
        };
        if let Err(e) = self.log.record_event(event, None).await {
            tracing::warn!(error = %e, "couldn't record an account export");
        }

        Ok(ExportHead {
            document,
            file_name: format!(
                "kemlock-account-{}-{:04}{:02}{:02}.json",
                user,
                now.year(),
                u8::from(now.month()),
                now.day()
            ),
        })
    }
}
