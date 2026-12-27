//! Accounts.

use crate::ids::UserId;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use time::OffsetDateTime;
use uuid::Uuid;

/// An email address, trimmed and lower-cased, as accounts are keyed by it. Checked only loosely:
/// the real check is the verification mail.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Email(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not an email address")]
pub struct EmailError;

/// The domain of the address a server stores a copy of an account under when the copy came
/// through a space. Nobody has an address in it, and none is taken from a person or another server.
pub const SPACE_COPY_DOMAIN: &str = "shared-space-copy.invalid";

/// `text` with every address a server made up for a copy (`<32 hex>@` or `moving-<32 hex>@`
/// [`SPACE_COPY_DOMAIN`]) replaced by `with`. Such an address says nothing to anyone, so nothing
/// a person or a client reads carries one.
pub fn hide_set_aside<'a>(text: &'a str, with: &str) -> Cow<'a, str> {
    if !text.contains(SPACE_COPY_DOMAIN) {
        return Cow::Borrowed(text);
    }
    let at = format!("@{SPACE_COPY_DOMAIN}");
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(end) = rest.find(&at) {
        let after = end + at.len();
        match set_aside_start(&rest.as_bytes()[..end]) {
            Some(start) => {
                out.push_str(&rest[..start]);
                out.push_str(with);
            }
            None => out.push_str(&rest[..after]),
        }
        rest = &rest[after..];
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// Where the local part of a made-up address starts, when `before` ends with one. What it matches
/// is ASCII, so the index is a character boundary.
fn set_aside_start(before: &[u8]) -> Option<usize> {
    let start = before.len().checked_sub(32)?;
    if !before[start..].iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let moving = b"moving-";
    Some(if before[..start].ends_with(moving) {
        start - moving.len()
    } else {
        start
    })
}

impl Email {
    pub const MAX_LEN: usize = 254;

    pub fn parse(raw: &str) -> Result<Self, EmailError> {
        let s = raw.trim().to_lowercase();
        let valid = s.len() <= Self::MAX_LEN
            && !s.chars().any(char::is_whitespace)
            && s.split_once('@').is_some_and(|(local, domain)| {
                !local.is_empty()
                    && domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
            })
            && s.matches('@').count() == 1;
        if valid { Ok(Email(s)) } else { Err(EmailError) }
    }

    /// An address a person gives: well formed, and not in [`SPACE_COPY_DOMAIN`].
    pub fn parse_new(raw: &str) -> Result<Self, EmailError> {
        let email = Self::parse(raw)?;
        if email.is_reserved() {
            Err(EmailError)
        } else {
            Ok(email)
        }
    }

    /// Whether the address is in [`SPACE_COPY_DOMAIN`].
    pub fn is_reserved(&self) -> bool {
        self.0
            .split_once('@')
            .is_some_and(|(_, domain)| domain == SPACE_COPY_DOMAIN)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Email {
    type Error = EmailError;
    fn try_from(s: String) -> Result<Self, EmailError> {
        Email::parse(&s)
    }
}

impl From<Email> for String {
    fn from(e: Email) -> String {
        e.0
    }
}

/// Server roles. Space roles are separate and come with spaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    User,
    Admin,
}

/// The Argon2id settings and salt a client needs to make the master key (docs/crypto.md).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: Vec<u8>,
}

impl KdfParams {
    pub const DEFAULT_MEMORY_KIB: u32 = 64 * 1024;
    pub const DEFAULT_ITERATIONS: u32 = 3;
    pub const DEFAULT_PARALLELISM: u32 = 4;
    pub const SALT_LEN: usize = 16;

    /// The defaults for a new account, with the given random salt.
    pub fn new_account(salt: [u8; Self::SALT_LEN]) -> Self {
        KdfParams {
            memory_kib: Self::DEFAULT_MEMORY_KIB,
            iterations: Self::DEFAULT_ITERATIONS,
            parallelism: Self::DEFAULT_PARALLELISM,
            salt: salt.to_vec(),
        }
    }

    /// Whether a client-chosen setting is inside the bounds Amethystora Vault accepts:
    /// 2 to 10 passes, 16 to 1,024 MiB, 1 to 16 lanes (design, "Capabilities, client by client"),
    /// with a salt of exactly 16 bytes, no longer: the server stores the salt and hands it to
    /// anyone who asks for it, so its length is not the client's to choose.
    pub fn within_bounds(&self) -> bool {
        (2..=10).contains(&self.iterations)
            && (16 * 1024..=1024 * 1024).contains(&self.memory_kib)
            && (1..=16).contains(&self.parallelism)
            && self.salt.len() == Self::SALT_LEN
    }

    /// Whether these are exactly the settings of a new Klavidor-only account: the defaults and a
    /// 16-byte salt. Registration requires them. Prelogin answers an unknown email with these
    /// same defaults, so any other value would prove the account exists.
    pub fn is_account_default(&self) -> bool {
        self.memory_kib == Self::DEFAULT_MEMORY_KIB
            && self.iterations == Self::DEFAULT_ITERATIONS
            && self.parallelism == Self::DEFAULT_PARALLELISM
            && self.salt.len() == Self::SALT_LEN
    }
}

/// An account. The server holds only verifiers, wrapped keys and public keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub id: UserId,
    pub email: Email,
    pub name: Option<String>,
    pub role: Role,
    pub kdf: KdfParams,
    /// The OPAQUE registration record (opaque-ke's `ServerRegistration`).
    pub opaque_record: Option<Vec<u8>>,
    /// The root key wrapped as docs/crypto.md's password wrap.
    pub wrapped_root_key: Vec<u8>,
    /// The signed public-key bundle (docs/crypto.md).
    pub public_bundle: Vec<u8>,
    /// The `sig1` signature over the bundle.
    pub bundle_signature: Vec<u8>,
    /// The private keys sealed under the user key's `kemlock/v1/private-keys` child.
    pub sealed_private_keys: Vec<u8>,
    pub key_version: u32,
    /// Changes whenever sessions must end (password change, key replacement).
    pub security_stamp: Uuid,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl User {
    pub fn is_admin(&self) -> bool {
        self.role == Role::Admin
    }
}

/// Fixed byte length of a stored `opaque2` registration record (`opaque2-pq-spec.md §2.2`).
pub const OPAQUE2_RECORD_LEN: usize = 1854;

/// Whether `bytes` has the outer header and fixed length of an `opaque2_record`.
pub fn is_opaque2_record(bytes: &[u8]) -> bool {
    bytes.len() == OPAQUE2_RECORD_LEN && bytes.first() == Some(&2)
}

/// Per-account post-breach resilience settings stored alongside `users`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserResilience {
    /// `0` = `v1` password-only, `1` = `v2` 2SKD (`sk1`), `2` = `v3` 2SKD (`sk2` 256-bit).
    pub secret_key_version: u8,
    /// Server OPRF epoch (`opaque_epochs.epoch`) that `opaque_record` / `opaque2_record` was registered under.
    pub opaque_epoch: u32,
    /// Whether browser web-vault (`KemlockWeb`) sessions may sign in or unlock this account.
    pub allow_web_vault: bool,
    /// `1` = `opaque1` (RFC 9807 Ristretto255), `2` = `opaque2` (PQ-KEM AKE + tunneled OPRF).
    #[serde(default = "default_auth_protocol_version")]
    pub auth_protocol_version: u8,
}

const fn default_auth_protocol_version() -> u8 {
    1
}

impl Default for UserResilience {
    fn default() -> Self {
        UserResilience {
            secret_key_version: 0,
            opaque_epoch: 1,
            allow_web_vault: true,
            auth_protocol_version: 1,
        }
    }
}

/// Length of a sealed copy of a Secret Key: a 12-byte nonce, the 32 bytes and a 16-byte tag.
pub const SEALED_SECRET_KEY_LEN: usize = 60;

/// The account's Secret Key, sealed by a client under the user key for the person's other
/// devices, and the key version it was sealed for. The server can't open it.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKeyCopy {
    pub sealed: Vec<u8>,
    pub key_version: u32,
}

impl std::fmt::Debug for SecretKeyCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKeyCopy")
            .field("key_version", &self.key_version)
            .finish_non_exhaustive()
    }
}

/// What a write of new sign-in records does with the stored [`SecretKeyCopy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CopyChange {
    Keep,
    Set(SecretKeyCopy),
    /// The stored copy is of a Secret Key the account no longer uses.
    Drop,
}

/// Lifecycle state of a server OPRF `ServerSetup` epoch (`resilience-spec.md`, Pillar 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpaqueEpochStatus {
    Active,
    Retiring,
    Retired,
}

impl OpaqueEpochStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            OpaqueEpochStatus::Active => "active",
            OpaqueEpochStatus::Retiring => "retiring",
            OpaqueEpochStatus::Retired => "retired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(OpaqueEpochStatus::Active),
            "retiring" => Some(OpaqueEpochStatus::Retiring),
            "retired" => Some(OpaqueEpochStatus::Retired),
            _ => None,
        }
    }
}

/// Metadata for a versioned server OPRF epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpaqueEpoch {
    pub epoch: u32,
    pub status: OpaqueEpochStatus,
    pub created_at: OffsetDateTime,
    pub retired_at: Option<OffsetDateTime>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails_are_trimmed_and_lower_cased() {
        assert_eq!(
            Email::parse("  Ada@Example.COM ").map(|e| e.0),
            Ok("ada@example.com".to_owned())
        );
    }

    #[test]
    fn nobody_gives_an_address_in_the_space_copy_domain() {
        let stored = format!("0123@{SPACE_COPY_DOMAIN}");
        assert!(Email::parse(&stored).is_ok_and(|e| e.is_reserved()));
        assert_eq!(Email::parse_new(&stored), Err(EmailError));
        assert_eq!(
            Email::parse_new(&format!("ada@{}", SPACE_COPY_DOMAIN.to_uppercase())),
            Err(EmailError)
        );
        assert!(Email::parse_new("ada@example.com").is_ok());
    }

    #[test]
    fn a_made_up_address_is_hidden_wherever_it_stands() {
        let id = "0123456789abcdef0123456789abcdef";
        let body = format!(
            r#"{{"email":"{id}@{SPACE_COPY_DOMAIN}","by":"moving-{id}@{SPACE_COPY_DOMAIN}","own":"ada@example.com"}}"#
        );
        assert_eq!(
            hide_set_aside(&body, ""),
            r#"{"email":"","by":"","own":"ada@example.com"}"#
        );
        // The domain named on its own is no address.
        let text = format!("addresses in @{SPACE_COPY_DOMAIN} are refused");
        assert_eq!(hide_set_aside(&text, ""), text);
    }

    #[test]
    fn non_emails_are_refused() {
        for bad in [
            "",
            "ada",
            "ada@",
            "@example.com",
            "ada@example",
            "a b@example.com",
            "a@b@example.com",
            "ada@.com",
        ] {
            assert_eq!(Email::parse(bad), Err(EmailError), "{bad}");
        }
    }

    #[test]
    fn kdf_bounds_follow_amethystora() {
        let mut k = KdfParams::new_account([0; 16]);
        assert!(k.within_bounds());
        k.iterations = 1;
        assert!(!k.within_bounds());
    }

    #[test]
    fn the_salt_is_exactly_sixteen_bytes() {
        let mut k = KdfParams::new_account([0; 16]);
        for len in [0, 15, 17, 64, 100_000] {
            k.salt = vec![1; len];
            assert!(!k.within_bounds(), "{len}");
            assert!(!k.is_account_default(), "{len}");
        }
    }

    #[test]
    fn only_the_defaults_are_an_account_default() {
        assert!(KdfParams::new_account([9; 16]).is_account_default());
        let tweaks: [fn(&mut KdfParams); 3] = [
            |k| k.memory_kib = 32 * 1024,
            |k| k.iterations = 4,
            |k| k.parallelism = 2,
        ];
        for tweak in tweaks {
            let mut k = KdfParams::new_account([9; 16]);
            tweak(&mut k);
            assert!(k.within_bounds(), "still inside the bounds");
            assert!(!k.is_account_default());
        }
    }
}
