//! A server whose disk is almost full takes nothing new, and what is stored can still be edited
//! and deleted.

mod common;

use axum::http::StatusCode;
use common::*;
use kemlock_api_kem::testing::DpopSigner;
use serde_json::Value;

fn authed(session: &Session) -> Req<'_> {
    Req {
        access_token: Some(&session.access_token),
        ..Req::default()
    }
}

async fn put(client: &Client, session: &Session, item: Value, revision: Option<u64>) -> Reply {
    let id = item["id"].as_str().expect("an id").to_owned();
    let condition = match revision {
        Some(r) => ("if-match", r.to_string()),
        None => ("if-none-match", "*".to_owned()),
    };
    client
        .send(
            "PUT",
            &format!("/kem/v1/items/{id}"),
            Req {
                headers: vec![condition],
                body: Some(item),
                ..authed(session)
            },
        )
        .await
}

#[tokio::test]
async fn a_full_disk_refuses_new_items_and_keeps_edits_and_deletes() {
    let app = App::new(true);
    let client = Client::new(app.router.clone(), app.clock.clone(), DpopSigner::es256());
    let session = register_and_sign_in(&client, "sam@example.org").await;
    let id = new_item_id();
    let first = item_json(&session.user_id, &id, 1);
    let stored = put(&client, &session, first, None).await;
    assert_eq!(stored.status, StatusCode::CREATED, "{:?}", stored.json());

    app.api.live.set_storage_low(true);
    let new = item_json(&session.user_id, &new_item_id(), 1);
    let refused = put(&client, &session, new.clone(), None).await;
    assert_eq!(refused.status, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(refused.problem(), "server-storage-low");

    let edit = item_json(&session.user_id, &id, 2);
    let edited = put(&client, &session, edit, Some(1)).await;
    assert_eq!(edited.status, StatusCode::OK, "{:?}", edited.json());
    let mut gone = item_json(&session.user_id, &id, 3);
    gone["deleted"] = Value::Bool(true);
    gone.as_object_mut()
        .expect("an object")
        .remove("ciphertext");
    gone.as_object_mut().expect("an object").remove("itemKey");
    let deleted = put(&client, &session, gone, Some(2)).await;
    assert_eq!(deleted.status, StatusCode::OK, "{:?}", deleted.json());

    app.api.live.set_storage_low(false);
    let taken = put(&client, &session, new, None).await;
    assert_eq!(taken.status, StatusCode::CREATED, "{:?}", taken.json());
}

#[tokio::test]
async fn a_batch_that_is_too_long_or_repeats_an_item_is_refused_before_anything_is_looked_up() {
    let app = App::new(true);
    let client = Client::new(app.router.clone(), app.clock.clone(), DpopSigner::es256());
    let session = register_and_sign_in(&client, "sam@example.org").await;
    // Were the limits looked at first, each of these would be refused for the full disk.
    app.api.live.set_storage_low(true);
    let write = |id: &str| {
        serde_json::json!({
            "expectedRevision": null,
            "item": item_json(&session.user_id, id, 1),
        })
    };
    let long: Vec<Value> = (0..501).map(|_| write(&new_item_id())).collect();
    let id = new_item_id();
    let twice = vec![write(&id), write(&id)];
    for writes in [long, twice] {
        let refused = client
            .send(
                "POST",
                "/kem/v1/items:batch",
                Req {
                    body: Some(serde_json::json!({ "writes": writes })),
                    ..authed(&session)
                },
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{:?}",
            refused.json()
        );
    }
}

#[tokio::test]
async fn a_stranger_is_not_told_whether_an_account_has_room() {
    let app = App::new(true);
    let client = Client::new(app.router.clone(), app.clock.clone(), DpopSigner::es256());
    let sam = register_and_sign_in(&client, "sam@example.org").await;
    let other = Client::new(app.router.clone(), app.clock.clone(), DpopSigner::es256());
    let ana = register_and_sign_in(&other, "ana@example.org").await;
    // Sam has no room for anything new.
    app.api
        .live
        .set_storage_limits(kemlock_app::quota::StorageLimits {
            total: None,
            vault: Some(1),
        });
    let theirs = item_json(&sam.user_id, &new_item_id(), 1);
    let single = put(&other, &ana, theirs.clone(), None).await;
    assert_eq!(single.status, StatusCode::FORBIDDEN, "{:?}", single.json());
    let batch = other
        .send(
            "POST",
            "/kem/v1/items:batch",
            Req {
                body: Some(serde_json::json!({
                    "writes": [{"expectedRevision": null, "item": theirs}],
                })),
                ..authed(&ana)
            },
        )
        .await;
    assert_eq!(batch.status, StatusCode::FORBIDDEN, "{:?}", batch.json());
}

#[tokio::test]
async fn a_full_disk_refuses_an_edit_that_makes_an_item_much_longer() {
    let app = App::new(true);
    let client = Client::new(app.router.clone(), app.clock.clone(), DpopSigner::es256());
    let session = register_and_sign_in(&client, "sam@example.org").await;
    let id = new_item_id();
    let stored = put(&client, &session, item_json(&session.user_id, &id, 1), None).await;
    assert_eq!(stored.status, StatusCode::CREATED, "{:?}", stored.json());

    app.api.live.set_storage_low(true);
    let mut long = item_json(&session.user_id, &id, 2);
    long["ciphertext"] = Value::String(b64(&[7; 4096]));
    let refused = put(&client, &session, long.clone(), Some(1)).await;
    assert_eq!(refused.problem(), "server-storage-low");

    app.api.live.set_storage_low(false);
    let taken = put(&client, &session, long, Some(1)).await;
    assert_eq!(taken.status, StatusCode::OK, "{:?}", taken.json());
}

#[tokio::test]
async fn deleting_an_item_the_server_never_held_is_held_like_a_new_one() {
    let app = App::new(true);
    let client = Client::new(app.router.clone(), app.clock.clone(), DpopSigner::es256());
    let session = register_and_sign_in(&client, "sam@example.org").await;
    let mut gone = item_json(&session.user_id, &new_item_id(), 1);
    gone["deleted"] = Value::Bool(true);
    gone.as_object_mut()
        .expect("an object")
        .remove("ciphertext");
    gone.as_object_mut().expect("an object").remove("itemKey");

    // It would leave a row behind: not on a full disk,
    app.api.live.set_storage_low(true);
    let refused = put(&client, &session, gone.clone(), None).await;
    assert_eq!(refused.problem(), "server-storage-low");
    app.api.live.set_storage_low(false);
    // and not in a full vault.
    app.api
        .live
        .set_storage_limits(kemlock_app::quota::StorageLimits {
            total: None,
            vault: Some(1),
        });
    let refused = put(&client, &session, gone, None).await;
    assert_eq!(refused.problem(), "storage-limit-exceeded");
}

#[tokio::test]
async fn repeated_small_edits_on_a_full_disk_end_in_507() {
    let app = App::new(true);
    let client = Client::new(app.router.clone(), app.clock.clone(), DpopSigner::es256());
    let session = register_and_sign_in(&client, "sam@example.org").await;
    // One item's log stops growing after 128 revisions, so the allowance is filled across
    // several items. 40 items of 128 log rows is more than 1 MiB.
    let mut ids = Vec::new();
    for _ in 0..40 {
        let id = new_item_id();
        let stored = put(&client, &session, item_json(&session.user_id, &id, 1), None).await;
        assert_eq!(stored.status, StatusCode::CREATED, "{:?}", stored.json());
        ids.push(id);
    }

    app.api.live.set_storage_low(true);
    // The allowance takes more writes than one minute of proofs, or than the proof ids one
    // account may have remembered. Those limits are not what this test is about.
    app.api.limits.device_proof.set_limit(10_000);
    app.api.limits.account_proof.set_limit(10_000);
    // Each edit stays within the slack a full disk still takes, and adds a log row.
    let mut revisions = vec![1u64; ids.len()];
    let mut refused = None;
    let mut writes = 0u32;
    'items: for (index, id) in ids.iter().enumerate() {
        for _ in 0..128 {
            writes += 1;
            if writes.is_multiple_of(1800) {
                // Proof ids stay remembered for two minutes, and a bucket a little longer. Two
                // such steps stay inside the access token's ten minutes.
                app.clock.advance(time::Duration::seconds(180));
            }
            revisions[index] += 1;
            let revision = revisions[index];
            let mut edit = item_json(&session.user_id, id, revision);
            edit["ciphertext"] = Value::String(b64(&vec![7; 64 + 200]));
            let reply = put(&client, &session, edit, Some(revision - 1)).await;
            if reply.status == StatusCode::INSUFFICIENT_STORAGE {
                refused = Some(reply);
                break 'items;
            }
            assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
        }
    }
    let refused = refused.expect("the allowance on a full disk runs out");
    assert_eq!(refused.problem(), "server-storage-low");

    // Deleting still works once the allowance is spent.
    let id = &ids[0];
    let mut gone = item_json(&session.user_id, id, revisions[0] + 1);
    gone["deleted"] = Value::Bool(true);
    gone.as_object_mut()
        .expect("an object")
        .remove("ciphertext");
    gone.as_object_mut().expect("an object").remove("itemKey");
    let deleted = put(&client, &session, gone, Some(revisions[0])).await;
    assert_eq!(deleted.status, StatusCode::OK, "{:?}", deleted.json());
}

#[tokio::test]
async fn an_account_at_the_log_bound_can_still_save_an_item_whose_log_is_full() {
    let app = App::new(true);
    let client = Client::new(app.router.clone(), app.clock.clone(), DpopSigner::es256());
    let session = register_and_sign_in(&client, "sam@example.org").await;
    let id = new_item_id();
    let stored = put(&client, &session, item_json(&session.user_id, &id, 1), None).await;
    assert_eq!(stored.status, StatusCode::CREATED, "{:?}", stored.json());
    for revision in 2..=128 {
        let edited = put(
            &client,
            &session,
            item_json(&session.user_id, &id, revision),
            Some(revision - 1),
        )
        .await;
        assert_eq!(edited.status, StatusCode::OK, "{:?}", edited.json());
    }
    app.api
        .live
        .set_storage_limits(kemlock_app::quota::StorageLimits {
            total: None,
            vault: Some(128 * kemlock_app::quota::CHANGE_ROW_BYTES),
        });
    let again = put(
        &client,
        &session,
        item_json(&session.user_id, &id, 129),
        Some(128),
    )
    .await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.json());
}
