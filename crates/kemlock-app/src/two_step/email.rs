//! Emailed codes, a two-step method.

use super::TwoStep;
use super::data::{
    CodeByEmail, Entry, PURPOSE_EMAIL, PURPOSE_EMAIL_SETUP, numeric_code, open_row, same,
    sealed_row,
};
use crate::error::AppError;
use crate::notices::{Notice, TwoStepCodeNotice};
use crate::passkeys::{ChallengeKind, ChallengeRepo};
use crate::platform::Platform;
use crate::ports::{SecretSeal, TwoFactor, TwoFactorMethod, TwoFactorRepo, TwoFactorWrite};
use kemlock_domain::{Email, User, UserId};
use time::{Duration, OffsetDateTime};

/// A setup code that was entered right, until the method is turned on.
#[derive(Debug)]
pub struct EmailChecked {
    data: CodeByEmail,
    now: OffsetDateTime,
}

impl<F, S, E, C> TwoStep<F, S, E, C>
where
    F: TwoFactorRepo,
    S: SecretSeal,
    E: Platform,
    C: ChallengeRepo,
{
    fn email_allowed(&self) -> Result<(), AppError> {
        if self.email_on() {
            Ok(())
        } else {
            Err(AppError::Invalid(
                "email codes are not enabled on this server",
            ))
        }
    }

    fn email_lifetime(&self) -> Duration {
        Duration::seconds(i64::from(self.settings.email_expiration_secs))
    }

    /// The account's email setup: its row and what the row holds.
    async fn email_row(&self, user: UserId) -> Result<Option<(TwoFactor, CodeByEmail)>, AppError> {
        let Some(row) = self
            .two_factor
            .list(user)
            .await?
            .into_iter()
            .find(|t| t.method == TwoFactorMethod::Email)
        else {
            return Ok(None);
        };
        let data = open_email(&self.seal, user, &row)?;
        Ok(Some((row, data)))
    }

    /// The address the account's codes go to, when the method is on.
    pub async fn email_address(&self, user: UserId) -> Result<Option<String>, AppError> {
        Ok(self
            .email_row(user)
            .await?
            .filter(|(row, _)| row.enabled)
            .map(|(_, data)| data.mailbox))
    }

    /// Sends a first code to `address`, to check it is one the person reads; the method is on once
    /// the code is entered ([`TwoStep::email_confirm`]). An account that has it on already is
    /// refused with `Duplicate`: it is taken off with a proof first.
    pub async fn email_begin(&self, user: UserId, address: &str) -> Result<(), AppError> {
        self.email_allowed()?;
        let address = address.trim();
        let to = Email::parse(address)
            .map_err(|_| AppError::Invalid("the email address isn't valid"))?;
        // Read under the account's lock: a method confirmed meanwhile stays on.
        self.two_factor
            .update_method(user, TwoFactorMethod::Email, |row| {
                if row.is_some_and(|row| row.enabled) {
                    return Err(AppError::Duplicate);
                }
                Ok((TwoFactorWrite::Keep, ()))
            })
            .await?;
        let now = self.env.now();
        // Asking for a new code does not give back the wrong entries the last one used: they carry
        // over while that code is still good, so a code can't be guessed at by asking again.
        let carried = self
            .challenges
            .take_challenge(user, ChallengeKind::EmailSetup, now)
            .await?
            .and_then(|s| open_row::<CodeByEmail, _>(&self.seal, PURPOSE_EMAIL_SETUP, user, &s))
            .filter(|earlier| {
                now.unix_timestamp() - earlier.mailed_at <= self.email_lifetime().whole_seconds()
            })
            .map_or(0, |earlier| earlier.misses);
        let code = numeric_code(&self.env, self.settings.email_token_size);
        let data = CodeByEmail::first(address, &code, now.unix_timestamp(), carried);
        self.challenges
            .put_challenge(
                user,
                ChallengeKind::EmailSetup,
                &sealed_row(&self.seal, PURPOSE_EMAIL_SETUP, user, &data),
                now + self.email_lifetime(),
            )
            .await?;
        self.notices
            .send(Notice::TwoStepCode(TwoStepCodeNotice { to, code }))
            .await;
        Ok(())
    }

    /// Turns the method on with the code sent to `address`. A wrong code or address is
    /// `Unauthorized` and counts as an attempt; past the limit the code is gone.
    pub async fn email_confirm(
        &self,
        user: UserId,
        address: &str,
        code: &str,
    ) -> Result<(), AppError> {
        let checked = self.email_check(user, address, code).await?;
        self.email_store(user, checked).await
    }

    /// The check of [`TwoStep::email_confirm`] alone. A caller that wants a proof spent between
    /// the check and the change calls this, then the proof (and [`TwoStep::email_retry`] when it
    /// fails, so the right code isn't lost), then [`TwoStep::email_store`].
    pub async fn email_check(
        &self,
        user: UserId,
        address: &str,
        code: &str,
    ) -> Result<EmailChecked, AppError> {
        self.email_allowed()?;
        let now = self.env.now();
        let state = self
            .challenges
            .take_challenge(user, ChallengeKind::EmailSetup, now)
            .await?
            .ok_or(AppError::Invalid(
                "no email code was asked for, or it expired",
            ))?;
        let mut data = open_row::<CodeByEmail, _>(&self.seal, PURPOSE_EMAIL_SETUP, user, &state)
            .ok_or(AppError::Invalid("the email code state isn't valid"))?;
        let right_address = same(&data.mailbox, address.trim());
        let right_code = data.check(code) == Entry::Right;
        if !(right_address && right_code) {
            if data.miss(u64::from(self.settings.email_attempts_limit)) {
                let sent = OffsetDateTime::from_unix_timestamp(data.mailed_at).unwrap_or(now);
                self.challenges
                    .put_back_challenge(
                        user,
                        ChallengeKind::EmailSetup,
                        &sealed_row(&self.seal, PURPOSE_EMAIL_SETUP, user, &data),
                        sent + self.email_lifetime(),
                    )
                    .await?;
            }
            return Err(AppError::Unauthorized);
        }
        Ok(EmailChecked { data, now })
    }

    /// Puts back the setup code a [`TwoStep::email_check`] took, when what came after it (the
    /// proof) was refused: the entry was right, so it isn't counted against the code.
    pub async fn email_retry(&self, user: UserId, checked: &EmailChecked) -> Result<(), AppError> {
        let sent =
            OffsetDateTime::from_unix_timestamp(checked.data.mailed_at).unwrap_or(checked.now);
        self.challenges
            .put_back_challenge(
                user,
                ChallengeKind::EmailSetup,
                &sealed_row(&self.seal, PURPOSE_EMAIL_SETUP, user, &checked.data),
                sent + self.email_lifetime(),
            )
            .await?;
        Ok(())
    }

    /// Turns the method on with what [`TwoStep::email_check`] accepted. `Duplicate` when it was
    /// turned on since: that enrolment stays, with its mailbox.
    pub async fn email_store(&self, user: UserId, checked: EmailChecked) -> Result<(), AppError> {
        let EmailChecked { mut data, now } = checked;
        data.use_up();
        let row = TwoFactor {
            user,
            method: TwoFactorMethod::Email,
            sealed_secret: sealed_row(&self.seal, PURPOSE_EMAIL, user, &data),
            enabled: true,
            created_at: now,
        };
        // Read and written under the account's lock.
        self.two_factor
            .update_method(user, TwoFactorMethod::Email, move |held| {
                if held.is_some_and(|held| held.enabled) {
                    return Err(AppError::Duplicate);
                }
                Ok((TwoFactorWrite::Put(row), ()))
            })
            .await
    }

    /// Takes the method off: the enrolment made at `enrolled`, the one the owner's proof was
    /// asked for. `NotFound` when that one is gone.
    pub async fn email_disable(
        &self,
        user: UserId,
        enrolled: OffsetDateTime,
    ) -> Result<(), AppError> {
        let removed = self
            .two_factor
            .remove_enrolment(user, TwoFactorMethod::Email, enrolled)
            .await?;
        if removed {
            Ok(())
        } else {
            Err(AppError::NotFound)
        }
    }

    /// Sends a new code to the address the account set up, for a sign-in that chose the method.
    /// `NotFound` when the account hasn't the method on.
    pub async fn email_send_login_code(&self, user: &User) -> Result<(), AppError> {
        self.email_allowed()?;
        let code = numeric_code(&self.env, self.settings.email_token_size);
        let issued = code.clone();
        let at = self.env.now().unix_timestamp();
        let (seal, id) = (&self.seal, user.id);
        // Read and written under the account's lock: a method removed meanwhile stays removed.
        let to = self
            .two_factor
            .update_method(id, TwoFactorMethod::Email, move |row| {
                let Some(row) = row.filter(|row| row.enabled) else {
                    return Ok::<_, AppError>((TwoFactorWrite::Keep, None));
                };
                let mut data = open_email(seal, id, &row)?;
                data.mail_again(issued, at);
                let to = Email::parse(&data.mailbox).map_err(|_| {
                    AppError::Invalid("the address set up for email codes isn't valid")
                })?;
                let row = TwoFactor {
                    sealed_secret: sealed_row(seal, PURPOSE_EMAIL, id, &data),
                    ..row
                };
                Ok((TwoFactorWrite::Put(row), Some(to)))
            })
            .await?
            .ok_or(AppError::NotFound)?;
        self.notices
            .send(Notice::TwoStepCode(TwoStepCodeNotice { to, code }))
            .await;
        Ok(())
    }

    /// Checks a code at sign-in. A code is good once: it is gone after it
    /// is entered, right or too late. A wrong entry counts, and the code is gone after
    /// the attempts limit of them.
    pub async fn email_verify(&self, user: UserId, code: &str) -> Result<(), AppError> {
        let limit = u64::from(self.settings.email_attempts_limit);
        let seal = &self.seal;
        // Checked and spent in one step under the account's lock, so of two sign-ins entering the
        // same code one finds it gone.
        let checked = self
            .two_factor
            .update_method(user, TwoFactorMethod::Email, move |row| {
                let Some(row) = row.filter(|row| row.enabled) else {
                    return Ok::<_, AppError>((TwoFactorWrite::Keep, None));
                };
                let mut data = open_email(seal, user, &row)?;
                let right = match data.check(code) {
                    Entry::NothingMailed => return Ok((TwoFactorWrite::Keep, None)),
                    Entry::Right => true,
                    Entry::Wrong => false,
                };
                if right || !data.miss(limit) {
                    data.use_up();
                }
                let sent = data.mailed_at;
                let row = TwoFactor {
                    sealed_secret: sealed_row(seal, PURPOSE_EMAIL, user, &data),
                    ..row
                };
                Ok((TwoFactorWrite::Put(row), Some((right, sent))))
            })
            .await?;
        let Some((true, sent)) = checked else {
            return Err(AppError::Unauthorized);
        };
        let deadline = sent.saturating_add(i64::from(self.settings.email_expiration_secs));
        if deadline < self.env.now().unix_timestamp() {
            return Err(AppError::Unauthorized);
        }
        Ok(())
    }
}

/// Moves the address of mailed codes along with the account's own, once the new one is confirmed.
/// Someone who changes address because the old mailbox is gone could not sign in otherwise. An
/// address that was set to another mailbox than the account's stays.
pub async fn email_follows<F: TwoFactorRepo, S: SecretSeal>(
    two_factor: &F,
    seal: &S,
    user: UserId,
    from: &Email,
    to: &Email,
) -> Result<(), AppError> {
    two_factor
        .update_method(user, TwoFactorMethod::Email, move |row| {
            let Some(row) = row else {
                return Ok::<_, AppError>((TwoFactorWrite::Keep, ()));
            };
            let mut data = open_email(seal, user, &row)?;
            if Email::parse(&data.mailbox).ok().as_ref() != Some(from) {
                return Ok((TwoFactorWrite::Keep, ()));
            }
            // A code on its way to the old mailbox is no longer good.
            data.use_up();
            to.as_str().clone_into(&mut data.mailbox);
            let row = TwoFactor {
                sealed_secret: sealed_row(seal, PURPOSE_EMAIL, user, &data),
                ..row
            };
            Ok((TwoFactorWrite::Put(row), ()))
        })
        .await
}

/// What an account's email row holds.
fn open_email<S: SecretSeal>(
    seal: &S,
    user: UserId,
    row: &TwoFactor,
) -> Result<CodeByEmail, AppError> {
    open_row::<CodeByEmail, _>(seal, PURPOSE_EMAIL, user, &row.sealed_secret)
        .ok_or_else(|| AppError::Store("a stored email setup doesn't open".to_owned()))
}
