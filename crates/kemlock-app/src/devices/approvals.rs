//! Device approval: a new device asks, open devices list and answer, the new device polls.
//!
//! The server only relays. The new device makes a one-time `kx1` key pair and posts the public key
//! with its DPoP key's thumbprint; an open device checks the five-word phrase both show, seals the
//! root key to that public key (docs/crypto.md, context `"device-approval"`) and posts the box;
//! the new device opens it. The box is opaque here: only its length is checked.

use super::ports::{ApprovalRepo, DeviceNotices, MailClaim, NewDeviceNotice, RequestMail};
use crate::authenticate::Actor;
use crate::error::AppError;
use crate::platform::{Hasher, Platform};
use crate::ports::{DeviceRepo, Event, EventLog, UserRepo};
use crate::session::DeviceInfo;
use kemlock_domain::unlock::{
    ApprovalError, ApprovalId, ApprovalState, AuthRequest, HARD_HOURLY_REQUEST_LIMIT,
    HOURLY_REQUEST_LIMIT, KX1_PUBLIC_KEY_LEN, REQUEST_TTL, SOURCE_HOURLY_REQUEST_LIMIT,
    phrase_from_digest, phrase_input, sealed_key_len_ok, truncate_ip,
};
use kemlock_domain::{Device, DeviceKind, Email, UserId};
use std::collections::HashMap;
use std::net::IpAddr;
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// The most words a device name may have in a mail. Apps use short names ("Web vault, a browser
/// on macOS" is six words); anything longer is a sentence.
const MAIL_NAME_WORDS: usize = 6;

/// The asking device's name as a mail shows it. Whoever asks chose it, with no account of their
/// own, and knows the request's words. So a name is left out when it holds one of those words,
/// letters that only look like plain ones, more words than a device's name has, or something a
/// mail program could turn into a link or a number to call.
fn mail_name(name: &str, phrase: &str) -> String {
    fn letters(text: &str) -> String {
        text.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect()
    }
    let plain = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " .,'\u{2019}_()-".contains(c));
    let shown = letters(name);
    let reversed: String = shown.chars().rev().collect();
    let quotes = phrase
        .split(' ')
        .map(letters)
        .any(|word| !word.is_empty() && (shown.contains(&word) || reversed.contains(&word)));
    let words = name
        .split(|c: char| c.is_whitespace() || ",_()-".contains(c))
        .filter(|word| !word.is_empty())
        .count();
    // A dot before a letter is how a web address looks ("example.com"), and three dots how an IP
    // address does.
    let address = name
        .as_bytes()
        .windows(2)
        .any(|pair| pair[0] == b'.' && pair[1].is_ascii_alphabetic())
        || name.matches('.').count() >= 3;
    // Seven digits with no letter between them, however they are spaced out, is a number a phone
    // offers to call.
    let number = name
        .split(|c: char| c.is_ascii_alphabetic())
        .any(|run| run.chars().filter(char::is_ascii_digit).count() >= 7);
    if plain && !quotes && !address && !number && words <= MAIL_NAME_WORDS {
        name.to_owned()
    } else {
        "(name not shown)".to_owned()
    }
}

/// The five-word phrase of a request's one-time public key. Every client computes the same one.
pub fn phrase_for<H: Hasher>(hasher: &H, public_key: &[u8]) -> String {
    phrase_from_digest(&hasher.sha256(&phrase_input(public_key)))
}

/// The id of a request made at `at`: a version-7 UUID, the time in its first six bytes. Every
/// answer's id is made this way, stored or not, so that an id that was never stored expires at the
/// same moment a stored one does and polling can't tell them apart.
fn request_id<E: Platform>(env: &E, at: OffsetDateTime) -> ApprovalId {
    let millis = u64::try_from(at.unix_timestamp_nanos() / 1_000_000).unwrap_or(0);
    let mut bytes = env.bytes::<16>();
    bytes[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
    bytes[6] = 0x70 | (bytes[6] & 0x0f);
    bytes[8] = 0x80 | (bytes[8] & 0x3f);
    ApprovalId(Uuid::from_bytes(bytes))
}

/// Whether the request `id` names has run out, from the time the id itself carries. An id without
/// one (made before ids carried it) has not.
fn id_is_expired(id: ApprovalId, now: OffsetDateTime) -> bool {
    let bytes = id.0.as_bytes();
    if bytes[6] >> 4 != 7 {
        return false;
    }
    let mut millis = [0u8; 8];
    millis[2..].copy_from_slice(&bytes[..6]);
    let made = i128::from(u64::from_be_bytes(millis)) * 1_000_000;
    now.unix_timestamp_nanos() >= made + REQUEST_TTL.whole_nanoseconds()
}

pub(crate) fn same(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn answer_error(e: ApprovalError) -> AppError {
    match e {
        ApprovalError::Expired => AppError::Invalid("the request has expired"),
        ApprovalError::AlreadyAnswered | ApprovalError::NotApproved => {
            AppError::Invalid("the request was already answered")
        }
    }
}

/// How many of an account's requests in an hour the owner is mailed about, and a locked phone
/// rings for. One from an address approved within the hour is always told.
pub const NOTICES_PER_HOUR: usize = 3;

/// The most mails about new requests an account gets in an hour, those from addresses approved
/// within it included, however many addresses ask.
const MAILS_PER_HOUR: usize = NOTICES_PER_HOUR + SOURCE_HOURLY_REQUEST_LIMIT;

/// What a new device says when it asks.
#[derive(Clone, Debug)]
pub struct ApprovalRequestInput {
    pub email: String,
    pub device: DeviceInfo,
    /// The one-time `kx1` public key (1,600 bytes).
    pub public_key: Vec<u8>,
    /// The thumbprint of the DPoP key that signed this request; the device signs in with it.
    pub jkt: String,
    pub ip: IpAddr,
}

/// What the new device gets back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requested {
    pub id: ApprovalId,
    /// The phrase to show beside the one the open device shows.
    pub phrase: String,
    pub expires_at: OffsetDateTime,
    /// Whether the account was getting so many requests (30 an hour) that this one was held
    /// back among them: it is stored and shows on the account's open devices like the rest, but
    /// the owner may take a while to find it, so the new device says so.
    pub held_back: bool,
}

/// A request that has been checked and has its answer, not yet looked up or stored.
#[derive(Clone, Debug)]
pub struct PreparedRequest {
    /// What the new device is told, whatever the email turns out to be.
    pub answer: Requested,
    email: Email,
    input: ApprovalRequestInput,
    asked_at: OffsetDateTime,
}

/// A new device asks for approval.
#[derive(Debug)]
pub struct RequestApproval<U, A, N, E> {
    pub users: U,
    pub approvals: A,
    pub notices: N,
    pub env: E,
}

impl<U: UserRepo, A: ApprovalRepo, N: DeviceNotices, E: Platform> RequestApproval<U, A, N, E> {
    /// Stores the request and tells the account's owner. The answer for an email with no account
    /// looks the same as for one with an account, so this can't be used to find accounts; the
    /// request just never appears anywhere. An account takes 30 requests an hour, one address
    /// counting for 3 of them at most, and the owner is told (by mail, and by a ring on a locked
    /// phone) about the first 3 and any from an address approved within the hour (a few of those,
    /// as others may share it), 6 mails an hour at most: past a limit the answer is still the same
    /// one, so no limit shows anything about the account. A request from an address that has asked
    /// before and been answered is not held back, and while others are, the owner is mailed once
    /// an hour to say approvals are being throttled. A request is never refused for what others
    /// asked: a full hour drops an earlier one, and every stored one shows on the account's open
    /// devices at once. (A route may answer a source that asks too often with a 429, but it must
    /// do so for any email alike.)
    ///
    /// [`prepare`](Self::prepare) followed by [`complete`](Self::complete). A route answers
    /// between the two, so that the time an answer takes says nothing about the account either.
    pub async fn execute(&self, input: ApprovalRequestInput) -> Result<Requested, AppError> {
        let prepared = self.prepare(input)?;
        let mut answer = prepared.answer.clone();
        answer.held_back = self.complete(prepared).await?;
        Ok(answer)
    }

    /// Checks the request and settles the answer. Nothing is read or written.
    pub fn prepare(&self, input: ApprovalRequestInput) -> Result<PreparedRequest, AppError> {
        if input.public_key.len() != KX1_PUBLIC_KEY_LEN {
            return Err(AppError::Invalid(
                "the public key must be a 1600-byte kx1 key",
            ));
        }
        if input.jkt.is_empty() || input.jkt.len() > 128 {
            return Err(AppError::Invalid("the DPoP key thumbprint is missing"));
        }
        let email =
            Email::parse(&input.email).map_err(|_| AppError::Invalid("not an email address"))?;
        let now = self.env.now();
        let answer = Requested {
            id: request_id(&self.env, now),
            phrase: phrase_for(&self.env, &input.public_key),
            expires_at: now + REQUEST_TTL,
            held_back: false,
        };
        Ok(PreparedRequest {
            answer,
            email,
            input,
            asked_at: now,
        })
    }

    /// Stores the request, if the email has an account and the limits allow, and mails its owner.
    /// Says whether it was held back among the account's many requests.
    pub async fn complete(&self, prepared: PreparedRequest) -> Result<bool, AppError> {
        let PreparedRequest {
            answer,
            email,
            input,
            asked_at: now,
        } = prepared;
        let Some(user) = self.users.by_email(&email).await? else {
            return Ok(false);
        };
        // Switched off by the person: answered as an email with no account is.
        if !self.users.allow_device_requests(user.id).await? {
            return Ok(false);
        }

        let recent = self
            .approvals
            .requests_since(user.id, now - Duration::hours(1))
            .await?;
        let source = truncate_ip(input.ip);
        // No address has a limit of its own here: one is shared by many (an office, a carrier), and
        // dropping what is past it would let any of them keep the owner's requests out.
        let (answered, unanswered): (Vec<_>, Vec<_>) =
            recent.iter().filter(|r| r.ip == source).partition(|r| {
                matches!(r.state, ApprovalState::Approved | ApprovalState::Consumed)
            });
        // All addresses together take only so many "normal" ones, and one address only a few of
        // those, or it alone could hold the others back. An address one of whose requests was
        // answered in the last hour is the owner's own: its request is not held back.
        let mut per_source: HashMap<&str, usize> = HashMap::new();
        for earlier in &recent {
            *per_source.entry(earlier.ip.as_str()).or_default() += 1;
        }
        let counted: usize = per_source
            .values()
            .map(|asked| (*asked).min(SOURCE_HOURLY_REQUEST_LIMIT))
            .sum();
        let known = !answered.is_empty();
        let held_back = counted >= HOURLY_REQUEST_LIMIT && !known;
        // Others can share that address too, so what it rings past the first few is bounded.
        let rings_anyway = known && unanswered.len() < SOURCE_HOURLY_REQUEST_LIMIT;

        let device_name = Device::clean_name(&input.device.name);
        let request = AuthRequest {
            id: answer.id,
            user: user.id,
            device: input.device.resolve(&self.env),
            device_name: device_name.clone(),
            device_kind: input.device.kind,
            client_features: input.device.client_features.clone(),
            public_key: input.public_key,
            jkt: input.jkt,
            ip: source,
            // A request held back is stored like any other and shown on the account's own open
            // devices: storing it as answered would hide the owner's own request behind a
            // flood of look-alikes.
            state: ApprovalState::Pending,
            sealed_key: None,
            answered_at: None,
            approver_auth_time: None,
            approver_device: None,
            approver_stamp: None,
            created_at: now,
            expires_at: answer.expires_at,
        };
        // Only the first few requests of an hour are mailed and ring a locked phone, or anyone
        // who knows the email could keep it ringing. The owner's own address rings: what
        // strangers elsewhere asked for doesn't silence it.
        let claim = if held_back {
            Some(MailClaim {
                mail: RequestMail::Throttled,
                limit: 1,
            })
        } else if recent.len() < NOTICES_PER_HOUR || rings_anyway {
            Some(MailClaim {
                mail: RequestMail::NewRequest,
                limit: MAILS_PER_HOUR,
            })
        } else {
            None
        };
        // The counts and the insert are one step, so racing requests can't pass a limit
        // together. Past the hard limit an earlier request makes room: dropping the new one would
        // let anyone who knows the email keep the owner's out.
        let Some(mails) = self
            .approvals
            .insert_request_within(
                &request,
                now - Duration::hours(1),
                HARD_HOURLY_REQUEST_LIMIT,
                claim,
            )
            .await?
        else {
            // Nothing could make room, so there is nothing to list: answered like a dropped
            // request, not as held back, so the client doesn't say it is shown on the account's
            // open devices. Nobody is mailed either.
            return Ok(false);
        };
        // The person is waiting at the new device: the account's others show the request now, not
        // at their next sync, held back or not.
        if mails && !held_back {
            self.notices.nudge_approval(user.id, answer.expires_at);
        } else {
            self.notices.nudge_quietly(user.id);
        }
        if mails {
            let mut device_name = mail_name(&device_name, &answer.phrase);
            if held_back {
                // Tells the owner approvals are being throttled, so a real request that was held
                // back with the rest isn't a silence.
                device_name.push_str(
                    " (approval requests are being held back: this account is getting a lot of \
                     them)",
                );
            }
            self.notices
                .new_device(NewDeviceNotice {
                    to: user.email,
                    device_name,
                    device_kind: request.device_kind,
                    ip: request.ip.clone(),
                    at: now,
                })
                .await;
        }
        Ok(held_back)
    }
}

/// A pending request as an open device shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingApproval {
    pub id: ApprovalId,
    pub device_name: String,
    pub device_kind: DeviceKind,
    /// The request's address cut to its /24 (IPv4) or /48 (IPv6).
    pub ip: String,
    /// The five words the new device shows too.
    pub phrase: String,
    /// The request's one-time `kx1` public key (1,600 bytes): the open device works the phrase out
    /// from it itself and seals the root key to it.
    pub public_key: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// The account's open requests, for the "Review request" banner.
#[derive(Debug)]
pub struct ListApprovals<A, E> {
    pub approvals: A,
    pub env: E,
}

impl<A: ApprovalRepo, E: Platform> ListApprovals<A, E> {
    /// Pending, unexpired requests, newest first.
    pub async fn execute(&self, actor: &Actor) -> Result<Vec<PendingApproval>, AppError> {
        let now = self.env.now();
        Ok(self
            .approvals
            .pending_requests(actor.user, now)
            .await?
            .into_iter()
            .filter(|r| r.is_open(now))
            .map(|r| PendingApproval {
                phrase: phrase_for(&self.env, &r.public_key),
                public_key: r.public_key,
                id: r.id,
                device_name: r.device_name,
                device_kind: r.device_kind,
                ip: r.ip,
                created_at: r.created_at,
                expires_at: r.expires_at,
            })
            .collect())
    }
}

/// An open device's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The root key sealed to the request's public key (an opaque `kx1` sealed box).
    Approve {
        sealed_key: Vec<u8>,
    },
    Deny,
}

/// An open device answers a request.
#[derive(Debug)]
pub struct AnswerApproval<U, A, E, V> {
    pub users: U,
    pub approvals: A,
    pub env: E,
    pub events: V,
}

impl<U: UserRepo, A: ApprovalRepo, E: Platform, V: EventLog> AnswerApproval<U, A, E, V> {
    /// Whether this approval would be taken: the box has its shape and the request is one the
    /// account can still answer. Asked before a one-time proof is spent on it.
    pub async fn check_approve(
        &self,
        actor: &Actor,
        id: ApprovalId,
        sealed_key: &[u8],
    ) -> Result<(), AppError> {
        if !sealed_key_len_ok(sealed_key.len()) {
            return Err(AppError::Invalid("the sealed key has the wrong shape"));
        }
        let request = self
            .approvals
            .request(id)
            .await?
            .filter(|r| r.user == actor.user)
            .ok_or(AppError::NotFound)?;
        if !request.is_open(self.env.now()) {
            return Err(AppError::Invalid(
                "the request was already answered, or has expired",
            ));
        }
        Ok(())
    }

    /// Only a device of the account the request names can answer, and only once, before the
    /// request expires. A request of another account is `NotFound`. `approver_auth_time` is when
    /// the answering session originally signed in; on approval it is stored on the request so the
    /// new device is no fresher than its approver. `approver_stamp` is the security stamp that
    /// session holds, not the account's as it is now: an approval of a session that a password
    /// change or a rotation ended meanwhile is `Unauthorized`.
    pub async fn execute(
        &self,
        actor: &Actor,
        approver_auth_time: OffsetDateTime,
        approver_stamp: Uuid,
        id: ApprovalId,
        answer: Answer,
    ) -> Result<(), AppError> {
        let now = self.env.now();
        let mut request = self
            .approvals
            .request(id)
            .await?
            .filter(|r| r.user == actor.user)
            .ok_or(AppError::NotFound)?;
        let from = request.state;
        let action = match answer {
            Answer::Approve { sealed_key } => {
                if !sealed_key_len_ok(sealed_key.len()) {
                    return Err(AppError::Invalid("the sealed key has the wrong shape"));
                }
                request
                    .approve(sealed_key, approver_auth_time, now)
                    .map_err(answer_error)?;
                request.approver_device = Some(actor.device);
                request.approver_stamp = Some(approver_stamp);
                "device.approval_approved"
            }
            Answer::Deny => {
                request.deny(now).map_err(answer_error)?;
                "device.approval_denied"
            }
        };
        if !self.approvals.save_request(&request, from).await? {
            // Only an approval carries a stamp.
            if let Some(stamp) = request.approver_stamp
                && self
                    .users
                    .by_id(actor.user)
                    .await?
                    .is_none_or(|account| account.security_stamp != stamp)
            {
                return Err(AppError::Unauthorized);
            }
            return Err(AppError::Invalid("the request was already answered"));
        }
        let event = Event {
            actor: Some(actor.user),
            device: Some(actor.device),
            action,
            target: Some(id.to_string()),
            at: now,
        };
        if let Err(e) = self.events.record(event).await {
            tracing::warn!(action, error = %e, "couldn't record an event");
        }
        Ok(())
    }
}

/// What the new device learns when it polls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Poll {
    /// No answer yet. An id the server doesn't know or that isn't this device's polls the same, so
    /// polling can't be used to probe for requests.
    Pending,
    /// The root key sealed to the device's one-time public key, and the account it opens. The
    /// device needs the account id to rebuild the box's aad (docs/crypto.md, `"device-approval"`);
    /// it learns it only once someone has approved, so polling never reveals whether an email has
    /// an account.
    Approved {
        sealed_key: Vec<u8>,
        account: UserId,
    },
    Denied,
    Expired,
    /// The device already signed in with this answer.
    Used,
}

/// The new device polls for the answer.
#[derive(Debug)]
pub struct PollApproval<A, U, D, E> {
    pub approvals: A,
    pub users: U,
    pub devices: D,
    pub env: E,
}

impl<A: ApprovalRepo, U: UserRepo, D: DeviceRepo, E: Platform> PollApproval<A, U, D, E> {
    /// `jkt` is the thumbprint of the DPoP key that signed the poll: only the key that made the
    /// request can read its answer.
    pub async fn execute(&self, id: ApprovalId, jkt: &str) -> Result<Poll, AppError> {
        let now = self.env.now();
        let Some(request) = self
            .approvals
            .request(id)
            .await?
            .filter(|r| same(&r.jkt, jkt))
        else {
            return Ok(if id_is_expired(id, now) {
                Poll::Expired
            } else {
                Poll::Pending
            });
        };
        Ok(match request.state {
            ApprovalState::Pending if request.is_expired(now) => Poll::Expired,
            ApprovalState::Pending => Poll::Pending,
            ApprovalState::Approved if request.is_expired(now) => Poll::Expired,
            // The sealed key goes out only while the session that approved it stands.
            ApprovalState::Approved if !self.approver_stands(&request).await? => Poll::Expired,
            ApprovalState::Approved => match request.sealed_key {
                Some(sealed_key) => Poll::Approved {
                    sealed_key,
                    account: request.user,
                },
                None => Poll::Expired,
            },
            ApprovalState::Denied => Poll::Denied,
            ApprovalState::Consumed => Poll::Used,
        })
    }

    /// Whether the session that approved the request is still the account's: no "sign out my
    /// other devices" since, and the approving device still signed in.
    async fn approver_stands(&self, request: &AuthRequest) -> Result<bool, AppError> {
        let Some(user) = self.users.by_id(request.user).await? else {
            return Ok(false);
        };
        let Some(approver) = request.approver_device else {
            return Ok(false);
        };
        if request.approver_stamp != Some(user.security_stamp) {
            return Ok(false);
        }
        Ok(self
            .devices
            .get(approver)
            .await?
            .is_some_and(|device| device.user == user.id && device.dpop_jkt.is_some()))
    }
}

/// A job: deletes requests a day after they expired.
#[derive(Debug)]
pub struct PurgeApprovals<A, E> {
    pub approvals: A,
    pub env: E,
}

impl<A: ApprovalRepo, E: Platform> PurgeApprovals<A, E> {
    /// Returns how many requests went. Safe to run on every replica: it only deletes what has
    /// already expired.
    pub async fn execute(&self) -> Result<u64, AppError> {
        let before = self.env.now() - Duration::days(1);
        Ok(self.approvals.purge_requests(before).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::mail_name;

    #[test]
    fn a_name_that_could_stand_for_the_words_is_left_out_of_a_mail() {
        let phrase = "tulip anchor t-shirt mint ladle";
        for name in ["Firefox on Linux", "Ada\u{2019}s laptop (work)"] {
            assert_eq!(mail_name(name, phrase), name);
        }
        for name in [
            "Chrome Tu lip",
            "my tshirt",
            "pilut",
            "Chr\u{43e}me",
            "type: anchor!",
        ] {
            assert_eq!(mail_name(name, phrase), "(name not shown)", "{name}");
        }
    }

    #[test]
    fn a_name_that_reads_as_a_message_or_an_address_is_left_out_of_a_mail() {
        let phrase = "tulip anchor t-shirt mint ladle";
        for name in [
            "Web vault, a browser on macOS",
            "Klavidor for browsers, Chrome",
            "Klavidor on iPhone 15.2.1",
            "Pixel 9 128 GB 2026",
        ] {
            assert_eq!(mail_name(name, phrase), name);
        }
        for name in [
            "klavidor-help.com",
            "See Example.COM",
            "Go to 203.0.113.9",
            "Locked. Call 18005551234",
            "Call 1-800-555-1234 now",
            "Call (800) 555_12,34",
            "Blocked. Confirm your account with us today",
            "Your-account-is-locked-call-us-today",
        ] {
            assert_eq!(mail_name(name, phrase), "(name not shown)", "{name}");
        }
    }
}
