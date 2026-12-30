//! What a spaces use case can fail with. The API layer maps each variant to a status and a problem
//! type. [`AppError`] has no variant for a rule that pauses writes, so spaces keep their own; the
//! conversion into `AppError` is for code, like `put_item`, that returns that type.

use crate::error::AppError;
use crate::ports::StoreError;
use kemlock_domain::spaces::SpaceError;
use kemlock_domain::{ItemError, ItemId, Revision};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpacesError {
    /// A rule of the space refused the action.
    #[error(transparent)]
    Rule(#[from] SpaceError),
    /// The space, member, collection or grant isn't there.
    #[error("not found")]
    NotFound,
    #[error("already exists")]
    Duplicate,
    /// The space is federated and another server is its home: only that one deletes it.
    #[error("the space's home is another server")]
    HomeElsewhere,
    /// A change of the space's home waits for a server admin: it is not deleted until then.
    #[error("a change of the space's home waits for a server admin")]
    HomeUnsettled,
    /// A write of an item whose id another owner holds, naming the id the writer sent.
    #[error("the id of item {item} is taken")]
    ItemTaken { item: ItemId },
    /// A wrap of the account's root key was for a key version the account no longer has (not a
    /// collection's key version: that is `Rule(SpaceError::StaleKeyVersion)`).
    #[error("the account's key version is {current}")]
    StaleAccountKeys { current: u32 },
    /// A write over a revision the writer hadn't seen.
    #[error("item {item} changed: stored revision is {current:?}")]
    StaleItem {
        item: ItemId,
        current: Option<Revision>,
    },
    /// A rule of item writes (revision, size, owner) refused a write.
    #[error(transparent)]
    Item(ItemError),
    /// The space's join policies (two-step login, one space per member), or those of a space the
    /// account is in, refuse a restore or a role change. The API answers it as the join guard does.
    #[error(transparent)]
    Join(#[from] crate::policies::PoliciesError),
    /// The store failed; the message is for logs only.
    #[error("store failure: {0}")]
    Store(String),
}

impl From<StoreError> for SpacesError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict { item, current } => SpacesError::StaleItem { item, current },
            StoreError::Duplicate => SpacesError::Duplicate,
            StoreError::ItemTaken { item } => SpacesError::ItemTaken { item },
            StoreError::NotFound => SpacesError::NotFound,
            StoreError::StaleKeyVersion { current } => SpacesError::StaleAccountKeys { current },
            StoreError::SignatureRequired { item } => {
                SpacesError::from_item(item, ItemError::SignatureRequired)
            }
            StoreError::Space(rule) => SpacesError::Rule(rule),
            StoreError::EmailChangeStale
            | StoreError::LastWayIn
            | StoreError::SignInRemoved
            | StoreError::PasswordlessNotReady => SpacesError::Store(e.to_string()),
            StoreError::Backend(message) if message == super::ports::OWNER_REQUIRED => {
                SpacesError::Rule(SpaceError::LastOwner)
            }
            StoreError::Backend(message) if message == super::ports::NOT_AN_OWNER => {
                SpacesError::Rule(SpaceError::Forbidden(super::ports::NOT_AN_OWNER))
            }
            StoreError::Backend(message) if message == super::ports::HOME_ELSEWHERE => {
                SpacesError::HomeElsewhere
            }
            StoreError::Backend(message) if message == super::ports::HOME_UNSETTLED => {
                SpacesError::HomeUnsettled
            }
            StoreError::Backend(message) if message == super::ports::MEMBER_CHANGED => {
                SpacesError::Rule(SpaceError::State(
                    "the member changed while this was being done: try again",
                ))
            }
            StoreError::Backend(message) if message == super::ports::SPACE_CHANGED => {
                SpacesError::Rule(SpaceError::State(
                    "the space changed while this was being done: try again",
                ))
            }
            StoreError::Backend(message) if message == super::ports::COLLECTION_HOLDS_ITEMS => {
                SpacesError::Rule(SpaceError::Invalid(super::ports::COLLECTION_HOLDS_ITEMS))
            }
            StoreError::Backend(message) => SpacesError::Store(message),
        }
    }
}

impl SpacesError {
    /// An item rule failure; a stale write becomes `StaleItem` naming the item, and an id under
    /// another owner `ItemTaken`.
    pub fn from_item(item: ItemId, e: ItemError) -> Self {
        match e {
            ItemError::Stale { current, .. } => SpacesError::StaleItem { item, current },
            ItemError::Taken => SpacesError::ItemTaken { item },
            other => SpacesError::Item(other),
        }
    }
}

impl From<SpacesError> for AppError {
    fn from(e: SpacesError) -> Self {
        match e {
            // Someone outside a space learns nothing about it.
            SpacesError::Rule(SpaceError::NotAMember) | SpacesError::NotFound => AppError::NotFound,
            SpacesError::Rule(SpaceError::Forbidden(_)) => AppError::Forbidden,
            SpacesError::Rule(SpaceError::Invalid(why) | SpaceError::State(why)) => {
                AppError::Invalid(why)
            }
            SpacesError::Rule(SpaceError::KeysPending) => {
                AppError::Invalid("the space's keys must be replaced before this can be done")
            }
            SpacesError::Rule(SpaceError::StaleKeyVersion { .. }) => {
                AppError::Invalid("the collection's key was replaced; write under its new key")
            }
            SpacesError::Rule(SpaceError::FingerprintMismatch) => {
                AppError::Invalid("the fingerprint is not the one of the member's key bundle")
            }
            SpacesError::Rule(SpaceError::LastOwner) => {
                AppError::Invalid("a space needs at least one confirmed owner")
            }
            SpacesError::Duplicate => AppError::Duplicate,
            SpacesError::HomeElsewhere => AppError::Invalid(super::ports::HOME_ELSEWHERE),
            SpacesError::HomeUnsettled => AppError::Invalid(super::ports::HOME_UNSETTLED),
            SpacesError::ItemTaken { item } => AppError::ItemTaken { item },
            SpacesError::StaleAccountKeys { current } => AppError::StaleKeyVersion { current },
            SpacesError::StaleItem { item, current } => AppError::Conflict { item, current },
            SpacesError::Item(e) => AppError::Item(e),
            SpacesError::Join(_) => AppError::Forbidden,
            SpacesError::Store(message) => AppError::Store(message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stores_refusals_to_delete_a_space_of_another_home_keep_their_own_kind() {
        for (message, expected) in [
            (crate::spaces::HOME_ELSEWHERE, SpacesError::HomeElsewhere),
            (crate::spaces::HOME_UNSETTLED, SpacesError::HomeUnsettled),
        ] {
            let refused = StoreError::Backend(message.to_owned());
            assert_eq!(SpacesError::from(refused), expected);
        }
    }

    #[test]
    fn the_stores_refusal_to_leave_no_owner_is_the_last_owner_rule() {
        let refused = StoreError::Backend(crate::spaces::OWNER_REQUIRED.to_owned());
        assert_eq!(
            SpacesError::from(refused),
            SpacesError::Rule(SpaceError::LastOwner)
        );
        assert!(matches!(
            SpacesError::from(StoreError::Backend("down".to_owned())),
            SpacesError::Store(_)
        ));
    }
}
