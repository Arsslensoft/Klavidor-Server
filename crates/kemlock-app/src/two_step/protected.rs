//! Codes mailed to the account's own address, to show that the person asking still reads it.
//!
//! A protected action (showing the recovery code, changing a second step) takes one as its proof,
//! for a person with no password to type or whose second step makes the password alone too little.
//! A security report takes one before it looks the address up.
//!
//! Each purpose has a [`CodeSlot`], which holds one [`MailedCode`] per account, sealed, among the
//! stored challenges. A new code can be asked for every [`PROTECTED_REQUEST_DELAY_SECS`] and takes
//! the place of the one before. How long a code lives and how many wrong entries it survives are
//! the settings of the emailed second step. [`MailedCode::judge`] decides about an entry.

use super::TwoStep;
use super::data::{open, same, sealed};
use crate::error::AppError;
use crate::notices::{Notice, ProtectedActionNotice, ReportsEmailProofNotice};
use crate::passkeys::{ChallengeKind, ChallengeRepo};
use crate::platform::Platform;
use crate::ports::{SecretSeal, StoreError, TwoFactorRepo};
use kemlock_domain::{User, UserId};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

/// `SecretSeal` purpose of a protected action's state.
pub(crate) const PURPOSE_PROTECTED: &str = "protected-action";

/// `SecretSeal` purpose of the state of the code that proves the email of a security report lookup.
pub(crate) const PURPOSE_REPORTS_EMAIL: &str = "reports-email-proof";

/// Where one kind of mailed code keeps its state: the stored challenge it lives in and the purpose
/// it is sealed under. Two kinds never share a slot, so a code mailed for one can't answer the
/// other.
#[derive(Clone, Copy)]
struct CodeSlot {
    kind: ChallengeKind,
    purpose: &'static str,
    /// Whether the code needs only a mailer that sends now. A protected action's code also needs
    /// the emailed-code method to be offered (`KEMLOCK_EMAIL_2FA`); the code that proves an email
    /// for a report doesn't use that method, so its switch doesn't apply to it.
    mail_only: bool,
}

/// The code of a protected action (showing the recovery code, changing a second step).
const PROTECTED_SLOT: CodeSlot = CodeSlot {
    kind: ChallengeKind::ProtectedAction,
    purpose: PURPOSE_PROTECTED,
    mail_only: false,
};

/// The code that proves the account's email before it may be looked up in a breach database.
const REPORTS_SLOT: CodeSlot = CodeSlot {
    kind: ChallengeKind::ReportsEmail,
    purpose: PURPOSE_REPORTS_EMAIL,
    mail_only: true,
};

/// How long a person must wait before another code is sent.
pub const PROTECTED_REQUEST_DELAY_SECS: i64 = 30;

/// How long a spent or expired state is kept, so a late entry is told the code ran out and is not
/// mistaken for never having asked.
const KEEP_AFTER_EXPIRY: Duration = Duration::hours(1);

/// A code that was mailed, as its slot keeps it. The stored names are those of every release, so a
/// code on its way outlives an update, and a return to the release before.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MailedCode {
    #[serde(rename = "token")]
    code: String,
    /// In Unix seconds.
    #[serde(rename = "token_sent")]
    mailed_at: i64,
    #[serde(rename = "attempts")]
    misses: u64,
    /// What the code was mailed for, when it is for something that can change before it is
    /// entered: a keyed hash of the address it went to. A code is good only for the same value
    /// at entry. Nothing for the codes that don't need it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_to: Option<Vec<u8>>,
}

impl std::fmt::Debug for MailedCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailedCode")
            .field("mailed_at", &self.mailed_at)
            .field("misses", &self.misses)
            .finish_non_exhaustive()
    }
}

/// What is entered, and the rules it is held to.
struct Attempt<'a> {
    typed: &'a str,
    bound_to: Option<&'a [u8]>,
    now: i64,
    lifetime: i64,
    max_misses: u64,
}

/// What an entry means for the code it was compared with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Good,
    /// Wrong: it counts, and the code stays.
    Miss,
    /// Too many wrong entries came before. The code stays, so that the count does.
    WornOut,
    /// Its time is over: the code goes.
    TooLate,
    /// The right code, for something that has changed since: the code goes.
    Outdated,
}

impl MailedCode {
    /// The seconds until another code may be mailed, if that isn't now.
    fn wait(&self, now: i64) -> Option<i64> {
        let left = PROTECTED_REQUEST_DELAY_SECS - (now - self.mailed_at);
        (left > 0).then_some(left)
    }

    fn judge(&self, attempt: &Attempt<'_>) -> Verdict {
        if self.misses >= attempt.max_misses {
            Verdict::WornOut
        } else if attempt.now - self.mailed_at > attempt.lifetime {
            Verdict::TooLate
        } else if !same(&self.code, attempt.typed) {
            Verdict::Miss
        } else if self.bound_to.as_deref() != attempt.bound_to {
            Verdict::Outdated
        } else {
            Verdict::Good
        }
    }
}

/// Why a protected action's code wasn't sent or accepted. Each has a message of its own.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProtectedError {
    /// The server can't mail.
    #[error("email is disabled for this server")]
    Disabled,
    /// A code was sent less than 30 seconds ago; this many seconds to wait.
    #[error("wait {0} seconds before asking for another code")]
    Wait(i64),
    /// No code was asked for (or it was used up).
    #[error("no code was asked for")]
    NotFound,
    /// The code ran out of time or of attempts.
    #[error("the code has expired")]
    Expired,
    /// The code is wrong.
    #[error("the code is invalid")]
    Invalid,
    #[error(transparent)]
    App(#[from] AppError),
}

impl From<StoreError> for ProtectedError {
    fn from(e: StoreError) -> Self {
        ProtectedError::App(e.into())
    }
}

impl<F, S, E, C> TwoStep<F, S, E, C>
where
    F: TwoFactorRepo,
    S: SecretSeal,
    E: Platform,
    C: ChallengeRepo,
{
    fn protected_lifetime(&self) -> Duration {
        Duration::seconds(i64::from(self.settings.email_expiration_secs))
    }

    /// When the stored state of a code sent at `sent` goes: later than the code does.
    fn protected_keep_until(&self, sent: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(sent).unwrap_or(OffsetDateTime::UNIX_EPOCH)
            + self.protected_lifetime()
            + KEEP_AFTER_EXPIRY
    }

    async fn code_store(
        &self,
        slot: CodeSlot,
        user: UserId,
        kept: &MailedCode,
    ) -> Result<(), StoreError> {
        self.challenges
            .put_challenge(
                user,
                slot.kind,
                &sealed(&self.seal, slot.purpose, kept),
                self.protected_keep_until(kept.mailed_at),
            )
            .await
    }

    /// Makes and keeps a new code for `user` in `slot`, replacing any earlier code once 30 seconds
    /// have passed since it was sent, and returns it for the caller to mail.
    async fn code_issue(
        &self,
        slot: CodeSlot,
        user: UserId,
        bound_to: Option<&[u8]>,
    ) -> Result<String, ProtectedError> {
        let offered = if slot.mail_only {
            self.notices.mails()
        } else {
            self.email_on()
        };
        if !offered {
            return Err(ProtectedError::Disabled);
        }
        let now = self.env.now().unix_timestamp();
        if let Some(earlier) = self.code_take(slot, user).await?
            && let Some(seconds) = earlier.wait(now)
        {
            // Put back what was taken: the code before is still the one that works.
            self.code_store(slot, user, &earlier).await?;
            return Err(ProtectedError::Wait(seconds));
        }
        let fresh = MailedCode {
            code: super::data::numeric_code(&self.env, self.settings.email_token_size),
            mailed_at: now,
            misses: 0,
            bound_to: bound_to.map(<[u8]>::to_vec),
        };
        self.code_store(slot, user, &fresh).await?;
        Ok(fresh.code)
    }

    /// Takes the account's code out of `slot`. A caller that wants it to stay puts it back.
    async fn code_take(
        &self,
        slot: CodeSlot,
        user: UserId,
    ) -> Result<Option<MailedCode>, StoreError> {
        let stored = self
            .challenges
            .take_challenge(user, slot.kind, self.env.now())
            .await?;
        Ok(stored.and_then(|bytes| open(&self.seal, slot.purpose, &bytes)))
    }

    /// Mails a one-time code to the account's address, replacing any earlier code once 30 seconds
    /// have passed since it was sent.
    pub async fn protected_request(&self, user: &User) -> Result<(), ProtectedError> {
        let code = self.code_issue(PROTECTED_SLOT, user.id, None).await?;
        self.notices
            .send(Notice::ProtectedAction(ProtectedActionNotice {
                to: user.email.clone(),
                code,
            }))
            .await;
        Ok(())
    }

    /// [`TwoStep::protected_request`] for the code that proves the account's email before a
    /// security report may look it up: its own slot, so it is not the code of a protected action,
    /// and its own mail. `address_mac` is a keyed hash of the address the code goes to: the code
    /// works only while [`TwoStep::reports_email_validate`] is given the same one, so an address
    /// changed between the mail and the entry can't be proven by a code sent to the old one.
    pub async fn reports_email_request(
        &self,
        user: &User,
        address_mac: &[u8],
    ) -> Result<(), ProtectedError> {
        let code = self
            .code_issue(REPORTS_SLOT, user.id, Some(address_mac))
            .await?;
        self.notices
            .send(Notice::ReportsEmailProof(ReportsEmailProofNotice {
                to: user.email.clone(),
                code,
            }))
            .await;
        Ok(())
    }

    /// Checks a code the account was mailed. With `delete_if_valid` it is used up by a right
    /// entry; without, it can answer the next call of the same process too (a screen that asks for
    /// the proof, then acts on it). A wrong entry counts; a code that took `KEMLOCK_EMAIL_ATTEMPTS_LIMIT`
    /// of them is refused, and kept so the count stays.
    pub async fn protected_validate(
        &self,
        user: UserId,
        otp: &str,
        delete_if_valid: bool,
    ) -> Result<(), ProtectedError> {
        self.code_validate(PROTECTED_SLOT, user, otp, delete_if_valid, None)
            .await
    }

    /// Checks the code of [`TwoStep::reports_email_request`]. A right entry uses it up.
    /// `address_mac` is the hash of the account's address as it is now; a code mailed for another
    /// address is refused, and used up.
    pub async fn reports_email_validate(
        &self,
        user: UserId,
        code: &str,
        address_mac: &[u8],
    ) -> Result<(), ProtectedError> {
        self.code_validate(REPORTS_SLOT, user, code, true, Some(address_mac))
            .await
    }

    async fn code_validate(
        &self,
        slot: CodeSlot,
        user: UserId,
        otp: &str,
        delete_if_valid: bool,
        bound_to: Option<&[u8]>,
    ) -> Result<(), ProtectedError> {
        let mut kept = self
            .code_take(slot, user)
            .await?
            .ok_or(ProtectedError::NotFound)?;
        let verdict = kept.judge(&Attempt {
            typed: otp,
            bound_to,
            now: self.env.now().unix_timestamp(),
            lifetime: self.protected_lifetime().whole_seconds(),
            max_misses: u64::from(self.settings.email_attempts_limit),
        });
        let stays = match verdict {
            Verdict::Good => !delete_if_valid,
            Verdict::Miss => {
                kept.misses = kept.misses.saturating_add(1);
                true
            }
            Verdict::WornOut => true,
            Verdict::TooLate | Verdict::Outdated => false,
        };
        if stays {
            self.code_store(slot, user, &kept).await?;
        }
        match verdict {
            Verdict::Good => Ok(()),
            Verdict::Miss | Verdict::Outdated => Err(ProtectedError::Invalid),
            Verdict::WornOut | Verdict::TooLate => Err(ProtectedError::Expired),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mailed(misses: u64) -> MailedCode {
        MailedCode {
            code: "123456".to_owned(),
            mailed_at: 1000,
            misses,
            bound_to: Some(vec![7]),
        }
    }

    fn attempt<'a>(typed: &'a str, bound_to: &'a [u8], now: i64) -> Attempt<'a> {
        Attempt {
            typed,
            bound_to: Some(bound_to),
            now,
            lifetime: 600,
            max_misses: 3,
        }
    }

    #[test]
    fn an_entry_is_judged_by_count_then_time_then_code_then_purpose() {
        assert_eq!(
            mailed(2).judge(&attempt("123456", &[7], 1600)),
            Verdict::Good
        );
        assert_eq!(
            mailed(3).judge(&attempt("123456", &[7], 1601)),
            Verdict::WornOut
        );
        assert_eq!(
            mailed(0).judge(&attempt("000000", &[7], 1601)),
            Verdict::TooLate
        );
        assert_eq!(
            mailed(0).judge(&attempt("000000", &[8], 1600)),
            Verdict::Miss
        );
        assert_eq!(
            mailed(0).judge(&attempt("123456", &[8], 1600)),
            Verdict::Outdated
        );
    }

    #[test]
    fn another_code_waits_for_the_delay() {
        assert_eq!(mailed(0).wait(1000), Some(30));
        assert_eq!(mailed(0).wait(1029), Some(1));
        assert_eq!(mailed(0).wait(1030), None);
    }

    #[test]
    fn a_code_reads_and_writes_as_in_earlier_releases() {
        for json in [
            r#"{"token":"123456","token_sent":1000,"attempts":2}"#,
            r#"{"token":"123456","token_sent":1000,"attempts":0,"bound_to":[7]}"#,
        ] {
            let kept: MailedCode = serde_json::from_str(json).expect("reads");
            assert_eq!((kept.code.as_str(), kept.mailed_at), ("123456", 1000));
            assert_eq!(serde_json::to_string(&kept).expect("writes"), json);
        }
    }

    #[test]
    fn the_code_is_not_in_the_debug_output() {
        assert!(!format!("{:?}", mailed(0)).contains("123456"));
    }
}
