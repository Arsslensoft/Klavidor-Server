//! Deleting a space: who may, what goes with it, what is recorded, and the admin's way.

mod fakes;
mod space_fakes;

use fakes::{FakeEnv, FakeStore, actor};
use kemlock_app::ports::StoreError;
use kemlock_app::privacy::ErasureFiles;
use kemlock_app::spaces::{DeleteSpace, SpaceErasure, SpaceRepo, SpacesError};
use kemlock_domain::BlobId;
use kemlock_domain::spaces::{SpaceError, SpaceRole};
use space_fakes::{SpaceWorld, Spaces};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

/// The files a deletion asked to delete.
#[derive(Clone, Default)]
struct Files(Arc<Mutex<Vec<BlobId>>>);

impl ErasureFiles for Files {
    async fn delete_blob(&self, blob: BlobId) -> Result<(), StoreError> {
        self.0.lock().expect("the lock").push(blob);
        Ok(())
    }
}

fn deleting(w: &SpaceWorld, files: &Files) -> DeleteSpace<Spaces, Files, FakeStore, FakeEnv> {
    DeleteSpace {
        spaces: w.spaces.clone(),
        files: files.clone(),
        events: w.world.store.clone(),
        clock: w.world.env.clone(),
    }
}

fn forbidden(result: Result<(), SpacesError>) -> bool {
    matches!(result, Err(SpacesError::Rule(SpaceError::Forbidden(_))))
}

#[tokio::test]
async fn an_owner_deletes_the_space_and_everyone_in_it_is_told() {
    let w = SpaceWorld::new();
    let sam = w.user("sam@example.org").await;
    let lee = w.user("lee@example.org").await;
    let (space, _) = w.make_space(sam).await;
    w.join(space, sam, sam, lee, SpaceRole::Member, Vec::new())
        .await;
    let blob = BlobId::random();
    w.spaces.set_blobs(space, vec![blob]);
    let files = Files::default();

    let told = deleting(&w, &files)
        .execute(&actor(sam), space)
        .await
        .expect("an owner deletes");

    assert_eq!(told, BTreeSet::from([sam, lee]));
    assert_eq!(SpaceRepo::load(&w.spaces, space).await, Ok(None));
    assert_eq!(*files.0.lock().expect("the lock"), vec![blob]);
    let events = w.world.store.events();
    let recorded = events
        .iter()
        .find(|e| e.action == "space.delete")
        .expect("recorded");
    assert_eq!(recorded.actor, Some(sam));
    assert_eq!(recorded.target, Some(space.to_string()));

    let again = deleting(&w, &files).execute(&actor(sam), space).await;
    assert_eq!(again, Err(SpacesError::NotFound));
}

#[tokio::test]
async fn only_an_owner_deletes_and_an_outsider_learns_nothing() {
    let w = SpaceWorld::new();
    let sam = w.user("sam@example.org").await;
    let ada = w.user("ada@example.org").await;
    let lee = w.user("lee@example.org").await;
    let zed = w.user("zed@example.org").await;
    let (space, _) = w.make_space(sam).await;
    w.join(space, sam, sam, ada, SpaceRole::Admin, Vec::new())
        .await;
    w.join(space, sam, sam, lee, SpaceRole::Member, Vec::new())
        .await;
    let files = Files::default();

    for who in [ada, lee] {
        assert!(forbidden(
            deleting(&w, &files).may_delete(&actor(who), space).await
        ));
        let refused = deleting(&w, &files).execute(&actor(who), space).await;
        assert!(refused.is_err(), "{refused:?}");
    }
    assert_eq!(
        deleting(&w, &files).may_delete(&actor(zed), space).await,
        Err(SpacesError::NotFound)
    );
    assert!(w.spaces.member(space, sam).is_some(), "the space stays");
    assert!(
        !w.world
            .store
            .events()
            .iter()
            .any(|e| e.action == "space.delete")
    );
}

#[tokio::test]
async fn the_admin_console_deletes_any_space_and_leaves_the_record_to_its_caller() {
    let w = SpaceWorld::new();
    let sam = w.user("sam@example.org").await;
    let (space, _) = w.make_space(sam).await;
    let files = Files::default();

    let told = deleting(&w, &files)
        .erase(space)
        .await
        .expect("the space is deleted");

    assert_eq!(told, BTreeSet::from([sam]));
    assert_eq!(SpaceRepo::load(&w.spaces, space).await, Ok(None));
    assert!(
        !w.world
            .store
            .events()
            .iter()
            .any(|e| e.action == "space.delete")
    );
    assert_eq!(
        deleting(&w, &files).erase(space).await,
        Err(SpacesError::NotFound)
    );
}
