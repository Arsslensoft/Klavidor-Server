//! Devices signed in to an account.

use crate::ids::{DeviceId, UserId};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

/// What kind of app a device is, for the Devices screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceKind {
    KemlockAndroid,
    KemlockIos,
    KemlockWeb,
    /// The Klavidor browser extension, not the web vault: the Devices screen tells them apart.
    KemlockBrowser,
    KemlockCli,
    Amethystora,
    Other,
}

/// The device types the Klavidor browser extension sends at sign-in: Chrome 2, Firefox 3, Opera 4,
/// Edge 5 and Safari 20.
pub const BROWSER_DEVICE_TYPES: [i32; 5] = [2, 3, 4, 5, 20];

/// The browser a Klavidor extension runs in, from the device type it sends; `None` for any other
/// number.
pub fn browser_name(device_type: i32) -> Option<&'static str> {
    match device_type {
        2 => Some("Chrome"),
        3 => Some("Firefox"),
        4 => Some("Opera"),
        5 => Some("Edge"),
        20 => Some("Safari"),
        _ => None,
    }
}

/// A device. Its tokens are bound to its DPoP key, so a token copied off it is useless elsewhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: DeviceId,
    pub user: UserId,
    pub name: String,
    pub kind: DeviceKind,
    /// The RFC 7638 thumbprint of the device's DPoP public key.
    pub dpop_jkt: Option<String>,
    pub created_at: OffsetDateTime,
    pub last_seen_at: OffsetDateTime,
    /// The newer ways the app on the device says it supports (`clientFeatures`, such as
    /// `opaque2`), from its last sign-in or refresh; `None` when that one didn't say.
    pub client_features: Option<Vec<String>>,
    /// Whether a device signed in on this server with the key listed for it. False for one known
    /// only from another server's copy. The SQL store reads it from its registration mark, which
    /// only `DeviceRepo::register` writes.
    pub registered_here: bool,
}

impl Device {
    pub const MAX_NAME_LEN: usize = 64;

    /// The most feature names a client may report.
    pub const MAX_FEATURES: usize = 16;

    /// The most characters of one feature name.
    pub const MAX_FEATURE_LEN: usize = 32;

    /// The longest the names get joined by commas, as they are stored.
    pub const MAX_FEATURES_TEXT_LEN: usize = Self::MAX_FEATURES * (Self::MAX_FEATURE_LEN + 1) - 1;

    /// How long after it was last seen a device still counts when asking what every device of an
    /// account supports.
    pub const FEATURE_WINDOW: Duration = Duration::days(90);

    /// The feature names a client reported, as they are kept: sorted, each once. `None` when
    /// there are more than [`MAX_FEATURES`](Self::MAX_FEATURES), or one isn't 1 to 32 of
    /// `a-z`, `0-9` and `-`.
    pub fn clean_features(mut names: Vec<String>) -> Option<Vec<String>> {
        let well_formed = |name: &String| {
            (1..=Self::MAX_FEATURE_LEN).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        if names.len() > Self::MAX_FEATURES || !names.iter().all(well_formed) {
            return None;
        }
        names.sort_unstable();
        names.dedup();
        Some(names)
    }

    /// Feature names as one text, for a column or a sealed challenge.
    pub fn features_text(names: &[String]) -> String {
        names.join(",")
    }

    /// The names of a [`features_text`](Self::features_text).
    pub fn features_of_text(text: &str) -> Vec<String> {
        text.split(',')
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Whether the device said it supports `feature`.
    pub fn supports(&self, feature: &str) -> bool {
        self.client_features
            .as_ref()
            .is_some_and(|names| names.iter().any(|name| name == feature))
    }

    /// Whether the device counts when asking what every device seen since `seen_since` supports.
    /// A desktop vault that has never said counts however long ago it was seen: no released one
    /// supports any feature, and it may be opened again at any time. So does a copied device not
    /// seen here yet: its `last_seen_at` is only when it was made, and it may be in daily use on
    /// the server it came from.
    pub fn counts_since(&self, seen_since: OffsetDateTime) -> bool {
        self.last_seen_at >= seen_since
            || (self.kind == DeviceKind::Amethystora && self.client_features.is_none())
            || (!self.registered_here && self.last_seen_at == self.created_at)
    }

    /// The names that every one of `devices` that [counts](Self::counts_since) reports. None
    /// when no device counts.
    pub fn shared_features(devices: &[Device], seen_since: OffsetDateTime) -> Vec<String> {
        let mut counted = devices.iter().filter(|d| d.counts_since(seen_since));
        let Some(first) = counted.next() else {
            return Vec::new();
        };
        let mut shared = first.client_features.clone().unwrap_or_default();
        for device in counted {
            shared.retain(|name| device.supports(name));
        }
        shared
    }

    /// A device name as shown: trimmed, control characters dropped, at most 64 characters.
    pub fn clean_name(raw: &str) -> String {
        let cleaned: String = raw
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(Self::MAX_NAME_LEN)
            .collect();
        if cleaned.is_empty() {
            "Unnamed device".to_owned()
        } else {
            cleaned
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_browser_kind_is_its_own_stored_name() {
        let json = serde_json::to_string(&DeviceKind::KemlockBrowser).expect("serialises");
        assert_eq!(json, "\"kemlock-browser\"");
        let web = serde_json::to_string(&DeviceKind::KemlockWeb).expect("serialises");
        assert_ne!(json, web);
        let back: DeviceKind = serde_json::from_str("\"kemlock-browser\"").expect("parses");
        assert_eq!(back, DeviceKind::KemlockBrowser);
    }

    #[test]
    fn browsers_are_known_by_their_device_type() {
        assert_eq!(browser_name(2), Some("Chrome"));
        assert_eq!(browser_name(3), Some("Firefox"));
        assert_eq!(browser_name(4), Some("Opera"));
        assert_eq!(browser_name(5), Some("Edge"));
        assert_eq!(browser_name(20), Some("Safari"));
        for other in [0, 1, 6, 9, 10, 12, 19, 21, -2] {
            assert_eq!(browser_name(other), None, "{other}");
        }
        assert!(
            BROWSER_DEVICE_TYPES
                .iter()
                .all(|t| browser_name(*t).is_some())
        );
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn feature_names_are_sorted_and_checked() {
        assert_eq!(
            Device::clean_features(names(&["passkey-mldsa", "opaque2", "opaque2"])),
            Some(names(&["opaque2", "passkey-mldsa"]))
        );
        assert_eq!(Device::clean_features(Vec::new()), Some(Vec::new()));
        for bad in ["", "Opaque2", "a b", "a,b", "a_b", &"x".repeat(33)] {
            assert_eq!(Device::clean_features(names(&[bad])), None, "{bad:?}");
        }
        let many: Vec<String> = (0..17).map(|n| format!("f{n}")).collect();
        assert_eq!(Device::clean_features(many), None);
    }

    #[test]
    fn the_longest_report_fits_where_it_is_stored() {
        let long: Vec<String> = (0..16).map(|n| format!("{n:0>32}")).collect();
        let kept = Device::clean_features(long).expect("sixteen names of the full length");
        let text = Device::features_text(&kept);
        assert_eq!(text.len(), Device::MAX_FEATURES_TEXT_LEN);
        assert_eq!(Device::features_of_text(&text), kept);
        assert!(Device::features_of_text("").is_empty());
    }

    #[test]
    fn a_copied_device_counts_until_it_is_seen_here() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(1000);
        let made = now - Duration::days(100);
        let mut device = Device {
            id: DeviceId::random(),
            user: UserId::random(),
            name: "Phone".to_owned(),
            kind: DeviceKind::KemlockAndroid,
            dpop_jkt: None,
            created_at: made,
            last_seen_at: made,
            client_features: None,
            registered_here: false,
        };
        let since = now - Device::FEATURE_WINDOW;
        assert!(device.counts_since(since));
        // Registered here, its age says it is gone.
        device.registered_here = true;
        assert!(!device.counts_since(since));
        // Copied, and seen here since: its age here counts.
        device.registered_here = false;
        device.last_seen_at = made + Duration::days(1);
        assert!(!device.counts_since(since));
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(Device::clean_name("  Pixel\u{7}  "), "Pixel");
        assert_eq!(Device::clean_name(""), "Unnamed device");
        assert_eq!(Device::clean_name(&"x".repeat(100)).len(), 64);
    }
}
