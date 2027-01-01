//! The policy routes and the join guard in-process: a device signs in with real OPAQUE and DPoP,
//! then reads and sets a space's policies, and accepts or confirms against them.

mod common;
/// `space_fakes` names the fakes by their path at a test crate's root.
mod fakes {
    pub(crate) use super::common::fakes::*;
}
#[path = "../../kemlock-app/tests/send_fakes/mod.rs"]
mod send_fakes;
#[path = "../../kemlock-app/tests/space_fakes/mod.rs"]
mod space_fakes;

use axum::Router;
use axum::http::StatusCode;
use common::{App, Client, DOMAIN, Reply, Req, Session, b64, register_and_sign_in_with};
use kemlock_api_kem::testing::{DpopSigner, ProofClaims};
use kemlock_api_kem::{policies_router, spaces_router, with_join_guard};
use kemlock_app::Actor;
use kemlock_app::ports::{Clock, DeviceRepo, TwoFactor, TwoFactorMethod, TwoFactorRepo, UserRepo};
use kemlock_app::spaces::{
    CreateSpace, CreateSpaceInput, KeyBoxFacts, KeyBoxVerifier, NewCollection, SpacesError,
};
use kemlock_domain::DeviceId;
use kemlock_domain::spaces::CollectionId;
use kemlock_domain::{SpaceId, UserId};
use send_fakes::FakePolicies;
use serde_json::{Value, json};
use space_fakes::{FakeSpaces, name, sealed_key};
use time::macros::datetime;
use uuid::Uuid;

/// What the server holds, for seeding a space the routes no longer make.
struct Held {
    spaces: space_fakes::Spaces,
    store: common::fakes::FakeStore,
    clock: common::fakes::FakeClock,
}

/// Takes every box as signed with the sealer's first keys, as the ones seeded are.
struct FirstKeys;

impl KeyBoxVerifier for FirstKeys {
    async fn verify(
        &self,
        _facts: &KeyBoxFacts<'_>,
        _signature: &[u8],
    ) -> Result<u32, SpacesError> {
        Ok(1)
    }
}

struct Person {
    held: Held,
    client: Client,
    session: Session,
    id: UserId,
    email: String,
    /// The key this person signs confirmations with.
    signing: kemlock_crypto::sig1::SigningKey,
    /// The public-key bundle they registered, which carries that key's public half.
    bundle: Vec<u8>,
}

impl Person {
    async fn call(&self, method: &str, uri: &str, body: Option<Value>) -> Reply {
        self.client
            .send(
                method,
                uri,
                Req {
                    access_token: Some(self.session.access_token.as_str()),
                    body,
                    ..Req::default()
                },
            )
            .await
    }

    fn fingerprint(&self) -> Vec<u8> {
        kemlock_crypto::bundle::Bundle::from_bytes(&self.bundle)
            .expect("the bundle parses")
            .fingerprint()
            .to_vec()
    }
}

struct Rig {
    app: App,
    router: Router,
    spaces: space_fakes::Spaces,
}

impl Rig {
    fn new() -> Rig {
        let app = App::new(true);
        let spaces = FakeSpaces::new(app.store.clone());
        let policies = FakePolicies::new();
        let guarded = with_join_guard(
            spaces_router(app.api.clone(), spaces.clone()),
            app.api.clone(),
            spaces.clone(),
            policies.clone(),
        );
        let router = app.router.clone().merge(guarded).merge(policies_router(
            app.api.clone(),
            spaces.clone(),
            policies,
        ));
        Rig {
            app,
            router,
            spaces,
        }
    }

    async fn person(&self, email: &str) -> Person {
        let client = Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        );
        let signing = kemlock_crypto::sig1::SigningKey::generate();
        let session = register_and_sign_in_with(&client, email, |user| {
            common::fakes::signed_bundle(user, &signing)
        })
        .await;
        let id = UserId(session.user_id.parse().expect("a user id"));
        let bundle = real_bundle(id, &signing);
        Person {
            held: Held {
                spaces: self.spaces.clone(),
                store: self.app.store.clone(),
                clock: self.app.clock.clone(),
            },
            client,
            session,
            id,
            email: email.to_owned(),
            signing,
            bundle,
        }
    }

    /// Gives the person a confirmed two-step method.
    async fn enrol_two_step(&self, person: &Person) {
        TwoFactorRepo::put(
            &self.app.store,
            &TwoFactor {
                user: person.id,
                method: TwoFactorMethod::Totp,
                sealed_secret: vec![1; 40],
                enabled: true,
                created_at: datetime!(2026-03-01 12:00 UTC),
            },
        )
        .await
        .expect("enrolled");
    }
}

/// A public-key bundle for `user` with `signing`'s public key, which confirmations are checked
/// against. The exchange half is filler: the server only checks its length.
fn real_bundle(user: UserId, signing: &kemlock_crypto::sig1::SigningKey) -> Vec<u8> {
    kemlock_crypto::bundle::Bundle {
        account_id: *user.as_bytes(),
        key_version: 1,
        kx1_public: kemlock_crypto::kx1::PublicKey::from_bytes(&[0x42; 1600]).expect("a length"),
        sig_public: signing.public_key().expect("a public key").into(),
    }
    .to_bytes()
}

fn sealed(fill: u8) -> String {
    b64(&sealed_key(fill))
}

/// [`key_sig_bytes`] as the routes take it.
fn key_sig(
    by: &Person,
    space: Uuid,
    collection: Option<Uuid>,
    recipient: UserId,
    fill: u8,
) -> String {
    b64(&key_sig_bytes(by, space, collection, recipient, fill))
}

/// `by`'s signature over the box `sealed(fill)` of a space key (`collection` `None`) or
/// a collection key (docs/crypto.md, "Signed key boxes"), sealed to `recipient` at key version 1.
fn key_sig_bytes(
    by: &Person,
    space: Uuid,
    collection: Option<Uuid>,
    recipient: UserId,
    fill: u8,
) -> Vec<u8> {
    use kemlock_crypto::key_box::{self, Kind};
    let boxed = sealed_key(fill);
    let (kind, aad) = match collection {
        None => (
            Kind::Space,
            key_box::space_aad(space.as_bytes(), 1, recipient.as_bytes()),
        ),
        Some(collection) => (
            Kind::Collection,
            key_box::collection_aad(
                space.as_bytes(),
                collection.as_bytes(),
                1,
                recipient.as_bytes(),
            ),
        ),
    };
    key_box::Statement {
        kind,
        aad: &aad,
        sealed_box: &boxed,
        sealer: *by.id.as_bytes(),
        sealer_key_version: 1,
    }
    .sign(&by.signing)
    .expect("the box signs")
}

/// `owner` has a space made without a chain, as a server holds from before every space had one:
/// the route makes none any more.
async fn make_space(owner: &Person) -> (Uuid, Uuid) {
    let space = Uuid::new_v4();
    let collection = Uuid::new_v4();
    let input = CreateSpaceInput {
        id: SpaceId(space),
        name: name(1),
        sealed_space_key: sealed_key(2),
        space_key_signature: key_sig_bytes(owner, space, None, owner.id, 2),
        collection: NewCollection {
            id: CollectionId(collection),
            name: name(3),
            sealed_key: sealed_key(4),
            key_signature: key_sig_bytes(owner, space, Some(collection), owner.id, 4),
        },
    };
    let actor = Actor {
        user: owner.id,
        device: DeviceId::random(),
        admin: false,
    };
    CreateSpace {
        spaces: owner.held.spaces.clone(),
        events: owner.held.store.clone(),
        clock: owner.held.clock.clone(),
        boxes: FirstKeys,
    }
    .execute(&actor, input)
    .await
    .expect("the space is seeded");
    (space, collection)
}

async fn invite(owner: &Person, member: &Person, space: Uuid) {
    let reply = owner
        .call(
            "POST",
            &format!("/kem/v1/spaces/{space}/members"),
            Some(json!({"email": member.email, "role": "member", "grants": []})),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
}

async fn accept(member: &Person, space: Uuid) -> Reply {
    member
        .call(
            "POST",
            &format!("/kem/v1/spaces/{space}/members/me/accept"),
            Some(json!({})),
        )
        .await
}

/// Confirms `member`: `owner` signs, with their own key, that they compared the member's
/// fingerprint (docs/crypto.md, "Member confirmation"), which the server checks.
async fn confirm(owner: &Person, member: &Person, space: Uuid) -> Reply {
    let fingerprint: [u8; 64] = member
        .fingerprint()
        .try_into()
        .expect("a fingerprint is 64 bytes");
    let statement = kemlock_crypto::confirm::Statement {
        space: *space.as_bytes(),
        member: *member.id.as_bytes(),
        member_key_version: 1,
        fingerprint: &fingerprint,
        confirmer: *owner.id.as_bytes(),
    };
    let signature = statement
        .sign(&owner.signing)
        .expect("the confirmation signs");
    owner
        .call(
            "POST",
            &format!("/kem/v1/spaces/{space}/members/{}/confirm", member.id),
            Some(json!({
                "fingerprint": b64(&fingerprint),
                "statement": b64(&statement.to_bytes()),
                "signature": b64(&signature),
                "sealedSpaceKey": sealed(5),
                "sealedSpaceKeySignature": key_sig(owner, space, None, member.id, 5),
                "collectionKeys": [],
            })),
        )
        .await
}

async fn set_policies(owner: &Person, space: Uuid, body: Value) -> Reply {
    owner
        .call(
            "PUT",
            &format!("/kem/v1/spaces/{space}/policies"),
            Some(body),
        )
        .await
}

#[tokio::test]
async fn the_policy_routes_need_a_signed_in_device() {
    let rig = Rig::new();
    let client = Client::new(
        rig.router.clone(),
        rig.app.clock.clone(),
        DpopSigner::es256(),
    );
    let reply = client.get("/kem/v1/policies").await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert!(reply.header("dpop-nonce").is_some());
}

#[tokio::test]
async fn an_owner_sets_policies_and_a_member_reads_them() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, _) = make_space(&sam).await;

    // A space with none reads as everything off, with no date.
    let none = sam
        .call("GET", &format!("/kem/v1/spaces/{space}/policies"), None)
        .await;
    assert_eq!(none.status, StatusCode::OK);
    assert_eq!(none.json()["policies"]["twoStep"], false);
    assert_eq!(none.json()["updatedAt"], Value::Null);

    let set = set_policies(
        &sam,
        space,
        json!({
            "masterPassword": {"minLength": 14},
            "alwaysShowEmail": true,
            "sessionTimeoutMinutes": 30,
            "sessionTimeoutAction": "lock",
        }),
    )
    .await;
    assert_eq!(set.status, StatusCode::OK, "{:?}", set.json());
    let set = set.json();
    assert_eq!(set["policies"]["masterPassword"]["minLength"], 14);
    assert_eq!(set["policies"]["alwaysShowEmail"], true);
    assert_eq!(set["policies"]["requireSso"], false);
    assert_eq!(set["updatedBy"], sam.id.to_string());
    assert!(set["updatedAt"].is_i64());

    // Ana joins and reads them; she may not set them.
    invite(&sam, &ana, space).await;
    assert_eq!(accept(&ana, space).await.status, StatusCode::OK);
    assert_eq!(confirm(&sam, &ana, space).await.status, StatusCode::OK);
    let read = ana
        .call("GET", &format!("/kem/v1/spaces/{space}/policies"), None)
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.json()["policies"]["sessionTimeoutAction"], "lock");
    let refused = set_policies(&ana, space, json!({})).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // What binds Ana: the master password rules and the timeout, reported to her client.
    let mine = ana.call("GET", "/kem/v1/policies", None).await;
    assert_eq!(mine.status, StatusCode::OK);
    assert_eq!(mine.json()["masterPassword"]["minLength"], 14);
    assert_eq!(mine.json()["alwaysShowEmail"], true);
    assert_eq!(mine.json()["sessionTimeoutMinutes"], 30);
    // The owner is exempt from the Send policy of their own space.
    let sams = sam.call("GET", "/kem/v1/policies", None).await;
    assert_eq!(sams.json()["alwaysShowEmail"], false);
    assert_eq!(sams.json()["masterPassword"]["minLength"], 14);

    // Require SSO is one of the policies (there is no narrower route for it): the owner turns it
    // on, a member reads it, and a member can't turn it off.
    // It needs a provider: with none set up, turning it on is refused and nothing changes.
    let unset = set_policies(&sam, space, json!({"requireSso": true})).await;
    assert_eq!(unset.status, StatusCode::CONFLICT, "{:?}", unset.json());
    let read = sam
        .call("GET", &format!("/kem/v1/spaces/{space}/policies"), None)
        .await;
    assert_eq!(read.json()["policies"]["requireSso"], false);
    rig.app.store.set_sso(kemlock_app::sso::SsoSettings::new(
        "https://idp.test",
        "kemlock",
        datetime!(2026-11-26 10:00:00 UTC),
    ));
    let sso = set_policies(&sam, space, json!({"requireSso": true})).await;
    assert_eq!(sso.status, StatusCode::OK, "{:?}", sso.json());
    assert_eq!(sso.json()["policies"]["requireSso"], true);
    let read = ana
        .call("GET", &format!("/kem/v1/spaces/{space}/policies"), None)
        .await;
    assert_eq!(read.json()["policies"]["requireSso"], true);
    let refused = set_policies(&ana, space, json!({"requireSso": false})).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn members_may_use_shared_passkeys_until_an_owner_closes_them() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, _) = make_space(&sam).await;
    invite(&sam, &ana, space).await;
    assert_eq!(accept(&ana, space).await.status, StatusCode::OK);
    assert_eq!(confirm(&sam, &ana, space).await.status, StatusCode::OK);

    // On by default: nothing is closed, and the name is part of the answer.
    let none = ana
        .call("GET", &format!("/kem/v1/spaces/{space}/policies"), None)
        .await;
    assert_eq!(none.json()["policies"]["noPasskeyUse"], false);

    let closed = set_policies(&sam, space, json!({"noPasskeyUse": true})).await;
    assert_eq!(closed.status, StatusCode::OK, "{:?}", closed.json());
    assert_eq!(closed.json()["policies"]["noPasskeyUse"], true);
    let read = ana
        .call("GET", &format!("/kem/v1/spaces/{space}/policies"), None)
        .await;
    assert_eq!(read.json()["policies"]["noPasskeyUse"], true);
    // It binds everyone, the owner included, and is reported with what binds the caller.
    for person in [&sam, &ana] {
        let mine = person.call("GET", "/kem/v1/policies", None).await;
        assert_eq!(mine.json()["noPasskeyUse"], true);
    }
    // A member may not change it.
    let refused = set_policies(&ana, space, json!({"noPasskeyUse": false})).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // A PUT that leaves it out opens the passkeys again.
    let open = set_policies(&sam, space, json!({"twoStep": false})).await;
    assert_eq!(open.status, StatusCode::OK, "{:?}", open.json());
    assert_eq!(open.json()["policies"]["noPasskeyUse"], false);
    let mine = ana.call("GET", "/kem/v1/policies", None).await;
    assert_eq!(mine.json()["noPasskeyUse"], false);
}

#[tokio::test]
async fn outsiders_learn_nothing_and_bad_settings_are_refused() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let eve = rig.person("eve@example.org").await;
    let (space, _) = make_space(&sam).await;

    let uri = format!("/kem/v1/spaces/{space}/policies");
    assert_eq!(
        eve.call("GET", &uri, None).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        eve.call("PUT", &uri, Some(json!({}))).await.status,
        StatusCode::NOT_FOUND
    );
    let missing = eve
        .call(
            "GET",
            &format!("/kem/v1/spaces/{}/policies", Uuid::new_v4()),
            None,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(
        sam.call("GET", "/kem/v1/spaces/nope/policies", None)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );

    for bad in [
        json!({"masterPassword": {"minLength": 500}}),
        json!({"sessionTimeoutMinutes": 0}),
        json!({"sessionTimeoutAction": "lock"}),
        json!({"sessionTimeoutMinutes": 5, "sessionTimeoutAction": "sleep"}),
        json!({"surprise": true}),
    ] {
        let reply = set_policies(&sam, space, bad.clone()).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let still = sam.call("GET", &uri, None).await;
    assert_eq!(still.json()["updatedAt"], Value::Null);
}

#[tokio::test]
async fn a_space_requiring_two_step_refuses_an_accept_until_there_is_one() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, _) = make_space(&sam).await;
    assert_eq!(
        set_policies(&sam, space, json!({"twoStep": true}))
            .await
            .status,
        StatusCode::OK
    );
    invite(&sam, &ana, space).await;

    let refused = accept(&ana, space).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.problem(), "policy-two-step-required");
    let view = ana
        .call("GET", &format!("/kem/v1/spaces/{space}"), None)
        .await
        .json();
    assert_eq!(view["me"]["state"], "invited", "she is still only invited");

    rig.enrol_two_step(&ana).await;
    assert_eq!(accept(&ana, space).await.status, StatusCode::OK);
}

#[tokio::test]
async fn confirming_is_checked_too() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, _) = make_space(&sam).await;
    invite(&sam, &ana, space).await;
    assert_eq!(accept(&ana, space).await.status, StatusCode::OK);

    // The policy came on after she accepted; confirming her is refused until she has two-step.
    set_policies(&sam, space, json!({"twoStep": true})).await;
    let refused = confirm(&sam, &ana, space).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.problem(), "policy-two-step-required");
    rig.enrol_two_step(&ana).await;
    assert_eq!(confirm(&sam, &ana, space).await.status, StatusCode::OK);
}

#[tokio::test]
async fn one_space_per_member_is_checked_in_both_directions() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (first, _) = make_space(&sam).await;
    let (second, _) = make_space(&zed).await;

    invite(&sam, &ana, first).await;
    assert_eq!(accept(&ana, first).await.status, StatusCode::OK);

    // The second space allows its members in no other space; Ana is in the first.
    set_policies(&zed, second, json!({"singleSpace": true})).await;
    invite(&zed, &ana, second).await;
    let refused = accept(&ana, second).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.problem(), "policy-single-space");

    // Without that policy there, but with it on the first, she is barred from the second.
    set_policies(&zed, second, json!({})).await;
    set_policies(&sam, first, json!({"singleSpace": true})).await;
    let barred = accept(&ana, second).await;
    assert_eq!(barred.status, StatusCode::FORBIDDEN);
    assert_eq!(barred.problem(), "policy-other-space-single");

    // With neither, she may.
    set_policies(&sam, first, json!({})).await;
    assert_eq!(accept(&ana, second).await.status, StatusCode::OK);
}

#[tokio::test]
async fn the_guard_leaves_everything_else_alone() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let (space, _) = make_space(&sam).await;
    // An accept for a space nobody invited her to is the handler's 404, not the guard's.
    let eve = rig.person("eve@example.org").await;
    assert_eq!(accept(&eve, space).await.status, StatusCode::NOT_FOUND);
    // The usual routes work through the guard.
    let list = sam.call("GET", "/kem/v1/spaces", None).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json().as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn join_guard_does_not_leak_membership_or_policy_to_unauthenticated_or_outsiders() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let eve = rig.person("eve@example.org").await;
    let (space, _) = make_space(&sam).await;
    set_policies(&sam, space, json!({"twoStep": true})).await;
    invite(&sam, &ana, space).await;

    // P1 (unauthenticated) must receive 401 on both accept and confirm, never 403 policy error.
    let anon = Client::new(
        rig.router.clone(),
        rig.app.clock.clone(),
        DpopSigner::es256(),
    );
    for path in [
        format!("/kem/v1/spaces/{space}/members/{}/accept", ana.id),
        format!("/kem/v1/spaces/{space}/members/{}/confirm", ana.id),
    ] {
        let reply = anon
            .send(
                "POST",
                &path,
                Req {
                    body: Some(json!({})),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
    }

    // P2 (authenticated outsider) must NOT get policy-two-step-required for Ana.
    let eve_confirm = confirm(&eve, &ana, space).await;
    assert_eq!(eve_confirm.status, StatusCode::NOT_FOUND);
    let eve_accept = eve
        .call(
            "POST",
            &format!("/kem/v1/spaces/{space}/members/{}/accept", ana.id),
            Some(json!({})),
        )
        .await;
    assert_eq!(eve_accept.status, StatusCode::FORBIDDEN);
    assert_ne!(
        eve_accept.problem(),
        "policy-two-step-required",
        "outsider must not learn Ana's 2FA/policy state"
    );

    // Ana herself (authenticated invitee) still hits the policy check.
    let ana_accept = accept(&ana, space).await;
    assert_eq!(ana_accept.status, StatusCode::FORBIDDEN);
    assert_eq!(ana_accept.problem(), "policy-two-step-required");
}

#[tokio::test]
async fn revoked_former_member_does_not_leak_space_policy_on_accept_or_confirm() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, _) = make_space(&sam).await;

    invite(&sam, &ana, space).await;
    assert_eq!(accept(&ana, space).await.status, StatusCode::OK);
    assert_eq!(confirm(&sam, &ana, space).await.status, StatusCode::OK);

    // Revoke Ana, then turn on a two-step policy (Ana has no two-step enrolled).
    let revoked = sam
        .call(
            "POST",
            &format!("/kem/v1/spaces/{space}/members/{}/revoke", ana.id),
            None,
        )
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{:?}", revoked.json());
    assert_eq!(
        set_policies(&sam, space, json!({"twoStep": true}))
            .await
            .status,
        StatusCode::OK
    );

    // A revoked former member calling accept must NOT receive the space's policy error.
    let ana_accept = accept(&ana, space).await;
    assert_eq!(ana_accept.status, StatusCode::CONFLICT);
    assert_ne!(
        ana_accept.problem(),
        "policy-two-step-required",
        "revoked former member must not probe space policies"
    );

    // Confirming a revoked former member must also skip the policy check.
    let sam_confirm = confirm(&sam, &ana, space).await;
    assert_ne!(
        sam_confirm.problem(),
        "policy-two-step-required",
        "confirm on a revoked member must not hit join policy guard"
    );
}

#[tokio::test]
async fn join_guard_enforces_device_dpop_jkt_and_email_confirmation_before_policies() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let ben = rig.person("ben@example.org").await;
    let (space, _) = make_space(&sam).await;
    assert_eq!(
        set_policies(&sam, space, json!({"twoStep": true}))
            .await
            .status,
        StatusCode::OK
    );
    invite(&sam, &ana, space).await;
    invite(&sam, &ben, space).await;

    // 1. Revoked device session (cleared dpop_jkt) gets 401 session-ended, NOT policy error.
    let device_id = DeviceId(Uuid::parse_str(&ana.session.device_id).expect("device uuid"));
    let mut device = DeviceRepo::get(&rig.app.store, device_id)
        .await
        .expect("read")
        .expect("device exists");
    device.dpop_jkt = None;
    DeviceRepo::upsert(&rig.app.store, &device)
        .await
        .expect("device updated");
    let revoked_session = accept(&ana, space).await;
    assert_eq!(revoked_session.status, StatusCode::UNAUTHORIZED);
    assert_eq!(revoked_session.problem(), "session-ended");
    assert!(revoked_session.header("dpop-nonce").is_some());

    // 2. Unconfirmed email account gets 403 email-not-confirmed, NOT policy error.
    rig.app.api.live.set_signups_verify(true);
    let now = rig.app.clock.now();
    UserRepo::hold_unconfirmed(
        &rig.app.store,
        ben.id,
        [7u8; 32],
        now,
        now + time::Duration::hours(1),
    )
    .await
    .expect("held unconfirmed");
    let unconfirmed = accept(&ben, space).await;
    assert_eq!(unconfirmed.status, StatusCode::FORBIDDEN);
    assert_eq!(unconfirmed.problem(), "email-not-confirmed");
    assert!(unconfirmed.header("dpop-nonce").is_some());
}

#[tokio::test]
async fn join_guard_never_fails_open_on_missing_invalid_or_expired_dpop() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (space, _) = make_space(&sam).await;
    assert_eq!(
        set_policies(&sam, space, json!({"twoStep": true}))
            .await
            .status,
        StatusCode::OK
    );
    invite(&sam, &ana, space).await;

    let accept_path = format!("/kem/v1/spaces/{space}/members/me/accept");
    let confirm_path = format!("/kem/v1/spaces/{space}/members/{}/confirm", ana.id);
    let unreadable_path = "/kem/v1/spaces/nope/members/me/accept";

    // Missing Authorization header must return 401 directly (even on unreadable join path).
    for path in [&accept_path[..], &confirm_path[..], unreadable_path] {
        let reply = ana
            .client
            .send(
                "POST",
                path,
                Req {
                    body: Some(json!({})),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
        assert!(reply.header("dpop-nonce").is_some(), "{path}");
    }

    // Missing DPoP proof header with a valid access token must return 401.
    let no_proof = ana
        .client
        .once(
            "POST",
            &accept_path,
            &Req {
                access_token: Some(ana.session.access_token.as_str()),
                no_proof: true,
                body: Some(json!({})),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(no_proof.status, StatusCode::UNAUTHORIZED);
    assert_eq!(no_proof.problem(), "invalid-dpop-proof");
    assert!(no_proof.header("dpop-nonce").is_some());

    // Malformed DPoP proof must return 401 directly.
    let bad_proof = ana
        .client
        .once(
            "POST",
            unreadable_path,
            &Req {
                access_token: Some(ana.session.access_token.as_str()),
                proof: Some("not-a-valid-jwt".to_owned()),
                body: Some(json!({})),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(bad_proof.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad_proof.problem(), "invalid-dpop-proof");

    // Expired DPoP proof (iat = now - 120) must return 401 and never fail open to the handler.
    let expired_proof = ana.client.key.proof(&ProofClaims {
        method: "POST",
        htu: &format!("{DOMAIN}{accept_path}"),
        iat: rig.app.clock.now().unix_timestamp() - 120,
        jti: "jti-expired-join-guard",
        access_token: Some(ana.session.access_token.as_str()),
        nonce: ana.client.nonce().as_deref(),
    });
    let expired = ana
        .client
        .once(
            "POST",
            &accept_path,
            &Req {
                access_token: Some(ana.session.access_token.as_str()),
                proof: Some(expired_proof),
                body: Some(json!({})),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    assert_eq!(expired.problem(), "invalid-dpop-proof");
    assert!(expired.header("dpop-nonce").is_some());
}

#[tokio::test]
async fn confirming_a_member_again_asks_no_rule_for_joining() {
    let rig = Rig::new();
    let sam = rig.person("sam@example.org").await;
    let zed = rig.person("zed@example.org").await;
    let ana = rig.person("ana@example.org").await;
    let (first, _) = make_space(&sam).await;
    let (second, _) = make_space(&zed).await;
    let (third, _) = make_space(&zed).await;

    // Ana is a member of the first space and an admin of the second, and has only accepted the
    // third.
    invite(&sam, &ana, first).await;
    assert_eq!(accept(&ana, first).await.status, StatusCode::OK);
    assert_eq!(confirm(&sam, &ana, first).await.status, StatusCode::OK);
    let reply = zed
        .call(
            "POST",
            &format!("/kem/v1/spaces/{second}/members"),
            Some(json!({"email": ana.email, "role": "admin", "grants": []})),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
    assert_eq!(accept(&ana, second).await.status, StatusCode::OK);
    assert_eq!(confirm(&zed, &ana, second).await.status, StatusCode::OK);
    invite(&zed, &ana, third).await;
    assert_eq!(accept(&ana, third).await.status, StatusCode::OK);

    // The first space turns on one space per member, which bars its members from joining others.
    set_policies(&sam, first, json!({"singleSpace": true})).await;
    let again = confirm(&zed, &ana, second).await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.json());
    let refused = confirm(&zed, &ana, third).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.problem(), "policy-other-space-single");
}
