//! What each two-step method keeps in its `two_factor` row.
//!
//! The row's `sealed_secret` is that JSON sealed under `server.key`, with a purpose per method.

use crate::ports::{Random, SecretSeal};
use crate::sealed::{open_bound, seal_bound};
use kemlock_domain::UserId;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// `SecretSeal` purpose of an email setup's row.
pub const PURPOSE_EMAIL: &str = "two-step-email";
/// `SecretSeal` purpose of a legacy YubiKey row (YubiKey OTPs are no longer supported; a stored
/// row is still kept).
pub const PURPOSE_YUBIKEY: &str = "two-step-yubikey";
/// `SecretSeal` purpose of a legacy Duo row (Duo is no longer supported; a stored row is still
/// kept).
pub const PURPOSE_DUO: &str = "two-step-duo";
/// `SecretSeal` purpose of an email address waiting for its first code.
pub(crate) const PURPOSE_EMAIL_SETUP: &str = "two-step-email-setup";

/// Emailed codes set up for an account: where they go, and the one on its way, if any.
///
/// Rows of every release hold it as JSON under the names in the `rename`s, which therefore stay.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CodeByEmail {
    /// The mailbox, which can be another than the account's own address.
    #[serde(rename = "email")]
    pub(crate) mailbox: String,
    /// The code that was mailed, until it is used up.
    #[serde(rename = "last_token")]
    outstanding: Option<String>,
    /// When the latest code was mailed, in Unix seconds.
    #[serde(rename = "token_sent")]
    pub(crate) mailed_at: i64,
    /// Wrong entries counted so far.
    #[serde(rename = "attempts")]
    pub(crate) misses: u64,
}

impl std::fmt::Debug for CodeByEmail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeByEmail")
            .field("mailed_at", &self.mailed_at)
            .field("misses", &self.misses)
            .finish_non_exhaustive()
    }
}

/// What entering a code came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    /// No code is waiting to be entered.
    NothingMailed,
    Wrong,
    Right,
}

impl CodeByEmail {
    /// A first code mailed to `mailbox`, with the wrong entries an earlier one left behind.
    pub(crate) fn first(mailbox: &str, code: &str, now: i64, misses: u64) -> Self {
        Self {
            mailbox: mailbox.to_owned(),
            outstanding: Some(code.to_owned()),
            mailed_at: now,
            misses,
        }
    }

    /// Another code was mailed: it takes the place of the one before, and the wrong entries stay
    /// counted, so asking again gives no guesses back.
    pub(crate) fn mail_again(&mut self, code: String, now: i64) {
        self.outstanding = Some(code);
        self.mailed_at = now;
    }

    /// Compares `typed` with the code on its way. It changes nothing.
    pub(crate) fn check(&self, typed: &str) -> Entry {
        match &self.outstanding {
            None => Entry::NothingMailed,
            Some(code) if same(code, typed.trim()) => Entry::Right,
            Some(_) => Entry::Wrong,
        }
    }

    /// Counts a wrong entry. Whether the code can still be entered: not once `limit` is reached.
    pub(crate) fn miss(&mut self, limit: u64) -> bool {
        self.misses = self.misses.saturating_add(1);
        self.misses < limit
    }

    /// No code is good any more, and the count starts over with the next one. After the limit too:
    /// what bounds guessing over many codes is the account's own count, which the API keeps.
    pub(crate) fn use_up(&mut self) {
        self.outstanding = None;
        self.misses = 0;
    }
}

/// Whether two texts are equal, in time that doesn't depend on where they differ.
pub(crate) fn same(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// `size` random digits, for an email code.
pub(crate) fn numeric_code<R: Random>(random: &R, size: u8) -> String {
    random_text(random, usize::from(size), b"0123456789")
}

/// Characters of `alphabet` drawn without modulo bias.
fn random_text<R: Random>(random: &R, size: usize, alphabet: &[u8]) -> String {
    let limit = 256 - (256 % alphabet.len());
    let mut out = String::with_capacity(size);
    while out.len() < size {
        let mut buf = [0u8; 32];
        random.fill(&mut buf);
        for byte in buf {
            if out.len() == size {
                break;
            }
            if usize::from(byte) < limit {
                out.push(char::from(alphabet[usize::from(byte) % alphabet.len()]));
            }
        }
    }
    out
}

/// Opens a row's sealed JSON as `T`.
pub(crate) fn open<T: for<'de> Deserialize<'de>, S: SecretSeal>(
    seal: &S,
    purpose: &str,
    sealed: &[u8],
) -> Option<T> {
    let plain = seal.open(purpose, sealed).ok()?;
    serde_json::from_slice(&plain).ok()
}

/// Seals `value` as JSON.
pub(crate) fn sealed<T: Serialize, S: SecretSeal>(seal: &S, purpose: &str, value: &T) -> Vec<u8> {
    // These types are plain structs of text and numbers: encoding them can't fail.
    let json = serde_json::to_vec(value).unwrap_or_default();
    seal.seal(purpose, &json)
}

/// Opens a row's sealed JSON as `T`: a secret of `user`'s own row, sealed for that account, or
/// under the bare purpose as rows were before secrets were bound to accounts. A row that is
/// written again is sealed bound, so the old ones go as they are used.
pub(crate) fn open_row<T: for<'de> Deserialize<'de>, S: SecretSeal>(
    seal: &S,
    purpose: &str,
    user: UserId,
    sealed: &[u8],
) -> Option<T> {
    let opened = open_bound(seal, purpose, user, sealed).ok()?;
    serde_json::from_slice(&opened.value).ok()
}

/// Seals `value` as JSON for `user`'s row.
pub(crate) fn sealed_row<T: Serialize, S: SecretSeal>(
    seal: &S,
    purpose: &str,
    user: UserId,
    value: &T,
) -> Vec<u8> {
    // These types are plain structs of text and numbers: encoding them can't fail.
    let json = serde_json::to_vec(value).unwrap_or_default();
    seal_bound(seal, purpose, user, &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Counter(std::sync::atomic::AtomicU8);

    impl Random for Counter {
        fn fill(&self, buf: &mut [u8]) {
            for b in buf {
                *b = self.0.fetch_add(7, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    #[test]
    fn codes_are_digits_of_the_size_asked() {
        let random = Counter(std::sync::atomic::AtomicU8::new(1));
        let code = numeric_code(&random, 8);
        assert_eq!(code.len(), 8);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
    }

    #[test]
    fn rows_of_earlier_releases_read_and_write_the_same() {
        for json in [
            r#"{"email":"a@b.c","last_token":null,"token_sent":1700000000,"attempts":2}"#,
            r#"{"email":"a@b.c","last_token":"123456","token_sent":1700000000,"attempts":0}"#,
        ] {
            let kept: CodeByEmail = serde_json::from_str(json).expect("reads");
            assert_eq!(kept.mailbox, "a@b.c");
            assert_eq!(kept.mailed_at, 1_700_000_000);
            assert_eq!(serde_json::to_string(&kept).expect("writes"), json);
        }
    }

    #[test]
    fn the_code_and_the_mailbox_are_not_in_the_debug_output() {
        let shown = format!("{:?}", CodeByEmail::first("a@b.c", "123456", 10, 0));
        assert!(
            !shown.contains("123456") && !shown.contains("a@b.c"),
            "{shown}"
        );
    }

    #[test]
    fn a_code_is_right_until_it_is_used_up() {
        let mut kept = CodeByEmail::first("a@b.c", "123456", 10, 0);
        assert_eq!(kept.check(" 123456 "), Entry::Right);
        assert_eq!(kept.check("123457"), Entry::Wrong);
        assert_eq!(kept.check(""), Entry::Wrong);
        kept.use_up();
        assert_eq!(kept.check("123456"), Entry::NothingMailed);
        assert_eq!(kept.check(""), Entry::NothingMailed);
    }

    #[test]
    fn wrong_entries_outlive_a_new_code_and_end_at_the_limit() {
        let mut kept = CodeByEmail::first("a@b.c", "123456", 10, 1);
        assert!(kept.miss(4));
        kept.mail_again("654321".to_owned(), 20);
        assert_eq!((kept.misses, kept.mailed_at), (2, 20));
        assert_eq!(kept.check("123456"), Entry::Wrong);
        assert_eq!(kept.check("654321"), Entry::Right);
        assert!(kept.miss(4));
        assert!(!kept.miss(4));
        kept.use_up();
        assert_eq!(kept.misses, 0);
    }
}
