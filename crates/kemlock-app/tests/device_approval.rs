//! Device approval: request, list, answer and poll.

mod fakes;

use fakes::unlock::*;
use fakes::*;
use kemlock_app::devices::{
    Answer, ApprovalRepo, ApprovalRequestInput, NOTICES_PER_HOUR, Poll, phrase_for,
};
use kemlock_app::ports::{Clock, DeviceRepo, TokenSigner, UserRepo};
use kemlock_app::{Actor, AppError, DeviceInfo, SignedIn};
use kemlock_domain::unlock::{
    ApprovalState, HARD_HOURLY_REQUEST_LIMIT, HOURLY_REQUEST_LIMIT, KX1_PUBLIC_KEY_LEN,
    REQUEST_TTL, SEALED_BOX_OVERHEAD, SOURCE_HOURLY_REQUEST_LIMIT,
};
use kemlock_domain::{DeviceId, DeviceKind, UserId};
use std::net::{IpAddr, Ipv4Addr};
use time::{Duration, OffsetDateTime};

const EMAIL: &str = "sam@example.org";
const NEW_JKT: &str = "new-device-jkt";

/// A world with one account that has a device signed in.
async fn account() -> (World, UserId, Actor) {
    let world = World::new().with_signups();
    let user = make_user(&world, EMAIL).await;
    let SignedIn::Tokens(tokens) = sign_in_with(&world, EMAIL, &PASSWORD, device("Pixel"), "jkt-1")
        .await
        .expect("signs in")
    else {
        panic!("tokens expected");
    };
    let open = Actor {
        user,
        device: tokens.device,
        admin: false,
    };
    (world, user, open)
}

fn public_key(byte: u8) -> Vec<u8> {
    vec![byte; KX1_PUBLIC_KEY_LEN]
}

fn sealed_box() -> Vec<u8> {
    vec![0x5b; SEALED_BOX_OVERHEAD + 64]
}

fn input(email: &str, key: Vec<u8>) -> ApprovalRequestInput {
    ApprovalRequestInput {
        email: email.to_owned(),
        device: DeviceInfo {
            id: None,
            name: "Firefox on Linux".to_owned(),
            kind: DeviceKind::KemlockWeb,
            client_features: None,
        },
        public_key: key,
        jkt: NEW_JKT.to_owned(),
        ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
    }
}

#[tokio::test]
async fn a_request_gets_an_id_a_phrase_and_a_15_minute_life() {
    let (world, user, _) = account().await;
    let notices = FakeNotices::default();
    let key = public_key(9);

    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, key.clone()))
        .await
        .expect("the request is accepted");

    assert_eq!(requested.phrase, phrase_for(&world.env, &key));
    assert_eq!(requested.phrase.split(' ').count(), 5);
    assert_eq!(requested.expires_at, world.env.now() + REQUEST_TTL);
    let stored = world
        .store
        .auth_request(requested.id)
        .expect("the request is stored");
    assert_eq!(stored.user, user);
    assert_eq!(stored.state, ApprovalState::Pending);
    assert_eq!(stored.public_key, key);
    assert_eq!(stored.jkt, NEW_JKT);
    assert_eq!(stored.ip, "203.0.113.0/24", "the address is cut to its /24");
    assert_eq!(stored.device_name, "Firefox on Linux");
}

#[tokio::test]
async fn the_account_is_told_about_the_new_device() {
    let (world, user, _) = account().await;
    let notices = FakeNotices::default();
    request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(9)))
        .await
        .expect("accepted");

    let sent = notices.new_devices();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to.as_str(), EMAIL);
    assert_eq!(sent[0].device_name, "Firefox on Linux");
    assert_eq!(sent[0].ip, "203.0.113.0/24");
    // Its open devices are told to look now, not at their next sync.
    assert_eq!(notices.nudged(), [user]);
}

#[tokio::test]
async fn an_unknown_email_looks_the_same_and_stores_nothing() {
    let (world, _, _) = account().await;
    let notices = FakeNotices::default();
    let key = public_key(9);

    let ghost = request_approval(&world, &notices)
        .execute(input("nobody@example.org", key.clone()))
        .await
        .expect("answers as for a real account");

    assert_eq!(ghost.phrase, phrase_for(&world.env, &key));
    assert_eq!(world.store.auth_request_count(), 0);
    assert!(notices.new_devices().is_empty());
    assert!(notices.nudged().is_empty());
    // Polling the ghost reads as pending, like a real request nobody has answered.
    assert_eq!(
        poll_approval(&world)
            .execute(ghost.id, NEW_JKT)
            .await
            .expect("polls"),
        Poll::Pending
    );
    // And it runs out when a real one would.
    world.env.clock.advance(REQUEST_TTL - Duration::seconds(1));
    assert_eq!(
        poll_approval(&world)
            .execute(ghost.id, NEW_JKT)
            .await
            .expect("polls"),
        Poll::Pending
    );
    world.env.clock.advance(Duration::seconds(1));
    assert_eq!(
        poll_approval(&world)
            .execute(ghost.id, NEW_JKT)
            .await
            .expect("polls"),
        Poll::Expired
    );
}

#[tokio::test]
async fn malformed_requests_are_refused() {
    let (world, _, _) = account().await;
    let notices = FakeNotices::default();
    let use_case = request_approval(&world, &notices);

    for key in [
        vec![],
        vec![1; KX1_PUBLIC_KEY_LEN - 1],
        vec![1; KX1_PUBLIC_KEY_LEN + 1],
    ] {
        assert!(matches!(
            use_case.execute(input(EMAIL, key)).await,
            Err(AppError::Invalid(_))
        ));
    }
    assert!(matches!(
        use_case.execute(input("not an email", public_key(1))).await,
        Err(AppError::Invalid(_))
    ));
    let mut no_key = input(EMAIL, public_key(1));
    no_key.jkt = String::new();
    assert!(matches!(
        use_case.execute(no_key).await,
        Err(AppError::Invalid(_))
    ));
    assert_eq!(world.store.auth_request_count(), 0);
}

/// A request from the address `203.0.<n>.7`: one source per `n`.
fn input_from(email: &str, key: Vec<u8>, n: u8) -> ApprovalRequestInput {
    ApprovalRequestInput {
        ip: IpAddr::V4(Ipv4Addr::new(203, 0, n, 7)),
        ..input(email, key)
    }
}

#[tokio::test]
async fn what_an_address_asked_before_never_keeps_its_next_request_out() {
    let (world, _, _) = account().await;
    let notices = FakeNotices::default();
    let use_case = request_approval(&world, &notices);

    for i in 0..SOURCE_HOURLY_REQUEST_LIMIT {
        world.env.clock.advance(Duration::seconds(1));
        use_case
            .execute(input(EMAIL, public_key(i as u8)))
            .await
            .expect("accepted");
    }
    assert_eq!(notices.new_devices().len(), NOTICES_PER_HOUR);

    // The next from the same address may be the owner's, behind the same office or carrier: it is
    // stored like the others, answered as a request for an email with no account is, and costs no
    // more mail.
    world.env.clock.advance(Duration::seconds(1));
    let key = public_key(99);
    let fourth = use_case
        .execute(input(EMAIL, key.clone()))
        .await
        .expect("answered like any other");
    assert!(world.store.auth_request(fourth.id).is_some());
    let stranger = use_case
        .execute(input("nobody@example.org", key.clone()))
        .await
        .expect("answered");
    assert_eq!(fourth.phrase, phrase_for(&world.env, &key));
    assert_eq!(fourth.phrase, stranger.phrase);
    assert_eq!(fourth.expires_at, stranger.expires_at);
    assert_eq!(notices.new_devices().len(), NOTICES_PER_HOUR);
}

#[tokio::test]
async fn all_addresses_take_thirty_an_hour_and_the_rest_are_stored_held_back_and_shown() {
    let (world, _, open) = account().await;
    let notices = FakeNotices::default();
    let use_case = request_approval(&world, &notices);

    for i in 0..HOURLY_REQUEST_LIMIT {
        let requested = use_case
            .execute(input_from(EMAIL, public_key(i as u8), i as u8))
            .await
            .expect("inside the limit");
        assert!(!requested.held_back, "{i}");
    }
    assert_eq!(world.store.auth_request_count(), HOURLY_REQUEST_LIMIT);
    // The owner is mailed about the first few only.
    assert_eq!(notices.new_devices().len(), NOTICES_PER_HOUR);

    // The next, from an address nobody has heard from, is stored like any other and shown on the
    // account's open devices, so a flood of look-alikes can't hide the owner's own request. The
    // new device is told it was held back, and the owner is told approvals are being throttled.
    let key = public_key(99);
    let held = use_case
        .execute(input_from(EMAIL, key.clone(), 200))
        .await
        .expect("answered like any other");
    assert_eq!(held.phrase, phrase_for(&world.env, &key));
    assert!(held.held_back);
    assert_eq!(
        world.store.auth_request(held.id).expect("stored").state,
        ApprovalState::Pending
    );
    assert_eq!(notices.new_devices().len(), NOTICES_PER_HOUR + 1);
    assert!(
        notices.new_devices()[NOTICES_PER_HOUR]
            .device_name
            .contains("held back")
    );
    // Only once: the ones after it cost the owner no more mail.
    use_case
        .execute(input_from(EMAIL, public_key(98), 201))
        .await
        .expect("answered like any other");
    assert_eq!(notices.new_devices().len(), NOTICES_PER_HOUR + 1);
    // The account's open devices look at once all the same: the held back one may be the owner's.
    assert_eq!(notices.nudged().len(), HOURLY_REQUEST_LIMIT + 2);
    // Only the first few ring a locked phone.
    assert_eq!(notices.rung(), NOTICES_PER_HOUR);
    let listed = list_approvals(&world).execute(&open).await.expect("lists");
    assert_eq!(listed.len(), HOURLY_REQUEST_LIMIT + 2);
    assert!(listed.iter().any(|p| p.id == held.id));
}

#[tokio::test]
async fn one_address_asking_many_times_holds_nobody_else_back() {
    let (world, _, _) = account().await;
    let notices = FakeNotices::default();
    let use_case = request_approval(&world, &notices);
    for i in 0..40u8 {
        use_case
            .execute(input(EMAIL, public_key(i)))
            .await
            .expect("accepted");
    }
    let elsewhere = use_case
        .execute(input_from(EMAIL, public_key(100), 1))
        .await
        .expect("accepted");
    assert!(!elsewhere.held_back);
    assert!(
        notices
            .new_devices()
            .iter()
            .all(|n| !n.device_name.contains("held back"))
    );
}

#[tokio::test]
async fn while_requests_are_held_back_the_owner_is_mailed_of_it_once_an_hour() {
    let (world, _, _) = account().await;
    let notices = FakeNotices::default();
    let use_case = request_approval(&world, &notices);
    // Spaced so that the hour holds just about as many as it takes, all the way through.
    for i in 0..60u8 {
        world.env.clock.advance(Duration::seconds(119));
        use_case
            .execute(input_from(EMAIL, public_key(i), i))
            .await
            .expect("accepted");
    }
    let throttled = notices
        .new_devices()
        .iter()
        .filter(|n| n.device_name.contains("held back"))
        .count();
    assert_eq!(throttled, 1);
}

#[tokio::test]
async fn approved_addresses_together_ring_only_so_often() {
    let (world, _, _) = account().await;
    let notices = FakeNotices::default();
    let use_case = request_approval(&world, &notices);
    for n in 150..153u8 {
        let asked = use_case
            .execute(input_from(EMAIL, public_key(n), n))
            .await
            .expect("accepted");
        let mut stored = world.store.auth_request(asked.id).expect("stored");
        stored
            .approve(sealed_box(), world.env.now(), world.env.now())
            .expect("pending");
        assert!(
            ApprovalRepo::save_request(&world.store, &stored, ApprovalState::Pending)
                .await
                .expect("saved")
        );
    }
    // Each of the three addresses may ring past the first few, but the account has a limit too.
    for n in 0..9u8 {
        use_case
            .execute(input_from(EMAIL, public_key(n), 150 + n % 3))
            .await
            .expect("accepted");
    }
    let most = NOTICES_PER_HOUR + SOURCE_HOURLY_REQUEST_LIMIT;
    assert_eq!(notices.new_devices().len(), most);
    assert_eq!(notices.rung(), most);
}

#[tokio::test]
async fn past_the_hard_limit_an_earlier_request_makes_room_for_a_new_one() {
    let (world, _, _) = account().await;
    let notices = FakeNotices::default();
    let use_case = request_approval(&world, &notices);

    // The owner's own device asked from this address and was approved.
    let mine = use_case
        .execute(input_from(EMAIL, public_key(1), 150))
        .await
        .expect("accepted");
    let mut stored = world.store.auth_request(mine.id).expect("stored");
    stored
        .approve(sealed_box(), world.env.now(), world.env.now())
        .expect("pending");
    assert!(
        ApprovalRepo::save_request(&world.store, &stored, ApprovalState::Pending)
            .await
            .expect("saved")
    );
    // Strangers use up the rest of the account's hour, each from a /24 of its own.
    let mut n = 0u8;
    while world.store.auth_request_count() < HARD_HOURLY_REQUEST_LIMIT {
        use_case
            .execute(input_from(EMAIL, public_key(n), n))
            .await
            .expect("answered");
        n += 1;
    }
    assert_eq!(world.store.auth_request_count(), HARD_HOURLY_REQUEST_LIMIT);

    // One more, from an address that has asked nothing, is stored all the same: one of the
    // waiting ones goes, not the answered one.
    let newcomer = use_case
        .execute(input_from(EMAIL, public_key(78), 220))
        .await
        .expect("answered");
    assert!(newcomer.held_back);
    assert!(world.store.auth_request(newcomer.id).is_some());
    assert!(world.store.auth_request(mine.id).is_some());
    assert_eq!(world.store.auth_request_count(), HARD_HOURLY_REQUEST_LIMIT);

    // The owner asks again from the address that was answered: a real request, shown on the open
    // devices whatever the hour holds, and told: strangers can't silence the owner's own.
    let (rung, mailed) = (notices.rung(), notices.new_devices().len());
    let again = use_case
        .execute(input_from(EMAIL, public_key(77), 150))
        .await
        .expect("answered");
    let stored = world.store.auth_request(again.id).expect("stored for real");
    assert_eq!(stored.state, ApprovalState::Pending);
    assert_eq!(notices.rung(), rung + 1);
    assert_eq!(notices.new_devices().len(), mailed + 1);

    // Others may share that address: they ring it only a few times more.
    for n in 0..5 {
        use_case
            .execute(input_from(EMAIL, public_key(60 + n), 150))
            .await
            .expect("answered");
    }
    assert_eq!(
        notices.new_devices().len(),
        mailed + SOURCE_HOURLY_REQUEST_LIMIT
    );
}

#[tokio::test]
async fn the_owner_is_mailed_about_three_requests_an_hour_however_many_come() {
    let (world, _, _) = account().await;
    let notices = FakeNotices::default();
    let use_case = request_approval(&world, &notices);
    for i in 0..NOTICES_PER_HOUR + 2 {
        world.env.clock.advance(Duration::seconds(1));
        use_case
            .execute(input_from(EMAIL, public_key(i as u8), i as u8))
            .await
            .expect("accepted");
    }
    // Every request is stored and shows on the open devices; only the first three are mailed.
    assert_eq!(world.store.auth_request_count(), NOTICES_PER_HOUR + 2);
    assert_eq!(notices.new_devices().len(), NOTICES_PER_HOUR);

    // An hour on, the next request is mailed again.
    world.env.clock.advance(Duration::hours(1));
    use_case
        .execute(input(EMAIL, public_key(50)))
        .await
        .expect("accepted");
    assert_eq!(notices.new_devices().len(), NOTICES_PER_HOUR + 1);
}

#[tokio::test]
async fn open_devices_list_pending_requests_with_phrase_ip_and_age() {
    let (world, user, open) = account().await;
    let notices = FakeNotices::default();
    let key = public_key(7);
    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, key.clone()))
        .await
        .expect("accepted");
    world.env.clock.advance(Duration::minutes(3));

    let listed = list_approvals(&world).execute(&open).await.expect("lists");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, requested.id);
    assert_eq!(listed[0].phrase, requested.phrase);
    assert_eq!(
        listed[0].public_key, key,
        "the open device gets the key to seal to"
    );
    assert_eq!(listed[0].ip, "203.0.113.0/24");
    assert_eq!(listed[0].device_name, "Firefox on Linux");
    assert_eq!(world.env.now() - listed[0].created_at, Duration::minutes(3));

    // Another account sees nothing of it.
    let stranger = make_user(&world, "kim@example.org").await;
    assert_ne!(stranger, user);
    assert!(
        list_approvals(&world)
            .execute(&actor(stranger))
            .await
            .expect("lists")
            .is_empty()
    );
}

#[tokio::test]
async fn expired_and_answered_requests_are_not_listed() {
    let (world, _, open) = account().await;
    let notices = FakeNotices::default();
    let old = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(1)))
        .await
        .expect("accepted");
    world.env.clock.advance(Duration::minutes(16));
    let fresh = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(2)))
        .await
        .expect("accepted");
    let answered = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(3)))
        .await
        .expect("accepted");
    answer_approval(&world)
        .execute(
            &open,
            world.env.now(),
            world.store.stamp_of(open.user),
            answered.id,
            Answer::Deny,
        )
        .await
        .expect("denies");

    let listed = list_approvals(&world).execute(&open).await.expect("lists");
    let ids: Vec<_> = listed.iter().map(|p| p.id).collect();
    assert_eq!(ids, vec![fresh.id]);
    assert!(!ids.contains(&old.id));
}

#[tokio::test]
async fn approving_relays_the_sealed_key_to_the_new_device() {
    let (world, user, open) = account().await;
    let notices = FakeNotices::default();
    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");
    assert_eq!(
        poll_approval(&world)
            .execute(requested.id, NEW_JKT)
            .await
            .expect("polls"),
        Poll::Pending
    );

    answer_approval(&world)
        .execute(
            &open,
            world.env.now(),
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Approve {
                sealed_key: sealed_box(),
            },
        )
        .await
        .expect("approves");

    assert_eq!(
        poll_approval(&world)
            .execute(requested.id, NEW_JKT)
            .await
            .expect("polls"),
        Poll::Approved {
            sealed_key: sealed_box(),
            account: user,
        }
    );
    let kinds: Vec<_> = world.store.events().iter().map(|e| e.action).collect();
    assert!(kinds.contains(&"device.approval_approved"));
}

#[tokio::test]
async fn a_denial_sends_no_key() {
    let (world, _, open) = account().await;
    let notices = FakeNotices::default();
    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");

    answer_approval(&world)
        .execute(
            &open,
            world.env.now(),
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Deny,
        )
        .await
        .expect("denies");

    assert_eq!(
        poll_approval(&world)
            .execute(requested.id, NEW_JKT)
            .await
            .expect("polls"),
        Poll::Denied
    );
    let stored = world.store.auth_request(requested.id).expect("stored");
    assert_eq!(stored.sealed_key, None);
}

#[tokio::test]
async fn a_request_takes_one_answer() {
    let (world, _, open) = account().await;
    let notices = FakeNotices::default();
    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");
    let answer = answer_approval(&world);

    answer
        .execute(
            &open,
            world.env.now(),
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Deny,
        )
        .await
        .expect("denies");
    let again = answer
        .execute(
            &open,
            world.env.now(),
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Approve {
                sealed_key: sealed_box(),
            },
        )
        .await;
    assert!(matches!(again, Err(AppError::Invalid(_))));
    assert_eq!(
        world
            .store
            .auth_request(requested.id)
            .expect("stored")
            .state,
        ApprovalState::Denied
    );
}

#[tokio::test]
async fn only_the_accounts_own_devices_can_answer() {
    let (world, _, _) = account().await;
    let notices = FakeNotices::default();
    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");
    let stranger = make_user(&world, "kim@example.org").await;

    let result = answer_approval(&world)
        .execute(
            &actor(stranger),
            world.env.now(),
            world.store.stamp_of(stranger),
            requested.id,
            Answer::Deny,
        )
        .await;
    assert_eq!(result, Err(AppError::NotFound));
    assert_eq!(
        world
            .store
            .auth_request(requested.id)
            .expect("stored")
            .state,
        ApprovalState::Pending
    );
}

#[tokio::test]
async fn a_box_of_the_wrong_size_or_an_expired_request_is_refused() {
    let (world, _, open) = account().await;
    let notices = FakeNotices::default();
    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");
    let answer = answer_approval(&world);

    let too_short = answer
        .execute(
            &open,
            world.env.now(),
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Approve {
                sealed_key: vec![1; 40],
            },
        )
        .await;
    assert!(matches!(too_short, Err(AppError::Invalid(_))));

    world.env.clock.advance(REQUEST_TTL);
    let late = answer
        .execute(
            &open,
            world.env.now(),
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Approve {
                sealed_key: sealed_box(),
            },
        )
        .await;
    assert_eq!(late, Err(AppError::Invalid("the request has expired")));
    assert_eq!(
        poll_approval(&world)
            .execute(requested.id, NEW_JKT)
            .await
            .expect("polls"),
        Poll::Expired
    );
}

#[tokio::test]
async fn only_the_requesting_key_can_read_the_answer() {
    let (world, _, open) = account().await;
    let notices = FakeNotices::default();
    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");
    answer_approval(&world)
        .execute(
            &open,
            world.env.now(),
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Approve {
                sealed_key: sealed_box(),
            },
        )
        .await
        .expect("approves");

    // Another key polls: it learns nothing, not even that the request exists.
    assert_eq!(
        poll_approval(&world)
            .execute(requested.id, "someone-elses-jkt")
            .await
            .expect("polls"),
        Poll::Pending
    );
}

#[tokio::test]
async fn an_approval_not_used_in_time_expires() {
    let (world, _, open) = account().await;
    let notices = FakeNotices::default();
    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");
    answer_approval(&world)
        .execute(
            &open,
            world.env.now(),
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Approve {
                sealed_key: sealed_box(),
            },
        )
        .await
        .expect("approves");

    world.env.clock.advance(Duration::minutes(15));
    assert_eq!(
        poll_approval(&world)
            .execute(requested.id, NEW_JKT)
            .await
            .expect("polls"),
        Poll::Expired
    );
}

#[tokio::test]
async fn purging_deletes_requests_a_day_after_they_expired() {
    let (world, _, _) = account().await;
    let notices = FakeNotices::default();
    request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");

    world.env.clock.advance(Duration::hours(23));
    assert_eq!(purge_approvals(&world).execute().await, Ok(0));
    world.env.clock.advance(Duration::hours(2));
    assert_eq!(purge_approvals(&world).execute().await, Ok(1));
    assert_eq!(world.store.auth_request_count(), 0);
}

#[tokio::test]
async fn the_device_id_the_client_names_is_kept() {
    let (world, _, _) = account().await;
    let notices = FakeNotices::default();
    let chosen = DeviceId::random();
    let mut request = input(EMAIL, public_key(7));
    request.device.id = Some(chosen);

    let requested = request_approval(&world, &notices)
        .execute(request)
        .await
        .expect("accepted");

    assert_eq!(
        world
            .store
            .auth_request(requested.id)
            .expect("stored")
            .device,
        chosen
    );
}

#[tokio::test]
async fn an_approved_device_inherits_its_approvers_auth_time() {
    let (world, _, open) = account().await;
    let approver_auth_time = world.env.now();
    let notices = FakeNotices::default();

    // The approving session is ten minutes old when it approves the new device.
    world.env.clock.advance(Duration::minutes(10));
    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");
    answer_approval(&world)
        .execute(
            &open,
            approver_auth_time,
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Approve {
                sealed_key: sealed_box(),
            },
        )
        .await
        .expect("approves");
    assert_eq!(
        world
            .store
            .auth_request(requested.id)
            .expect("stored")
            .approver_auth_time,
        Some(approver_auth_time)
    );

    let sign_in = device_sign_in(&world);
    let challenge = sign_in
        .challenge(requested.id, NEW_JKT)
        .await
        .expect("challenge");
    let tokens = tokens_of(sign_in.verify(&challenge, NEW_JKT).await.expect("signs in"));

    let claims = world
        .signer
        .verify(&tokens.access_token, world.env.now())
        .expect("valid token");
    assert_eq!(
        claims.auth_time, approver_auth_time,
        "the new device must inherit the approver's auth_time, not mint a fresh one"
    );

    // Refreshing the approved device's session keeps the inherited auth_time.
    world.env.clock.advance(Duration::minutes(2));
    let refreshed = world
        .refresh()
        .execute(&tokens.refresh_token, NEW_JKT)
        .await
        .expect("refreshes");
    let refreshed_claims = world
        .signer
        .verify(&refreshed.access_token, world.env.now())
        .expect("valid refreshed token");
    assert_eq!(refreshed_claims.auth_time, approver_auth_time);
}

#[tokio::test]
async fn a_fresh_approvers_auth_time_carries_into_the_approved_device() {
    let (world, _, open) = account().await;
    let approver_auth_time = world.env.now();
    let notices = FakeNotices::default();

    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");
    answer_approval(&world)
        .execute(
            &open,
            approver_auth_time,
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Approve {
                sealed_key: sealed_box(),
            },
        )
        .await
        .expect("approves");

    let sign_in = device_sign_in(&world);
    let challenge = sign_in
        .challenge(requested.id, NEW_JKT)
        .await
        .expect("challenge");
    let tokens = tokens_of(sign_in.verify(&challenge, NEW_JKT).await.expect("signs in"));

    let claims = world
        .signer
        .verify(&tokens.access_token, world.env.now())
        .expect("valid token");
    assert_eq!(claims.auth_time, approver_auth_time);
}

#[tokio::test]
async fn a_pre_migration_approval_without_approver_auth_time_is_never_fresh() {
    let (world, _, open) = account().await;
    let notices = FakeNotices::default();

    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");
    answer_approval(&world)
        .execute(
            &open,
            world.env.now(),
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Approve {
                sealed_key: sealed_box(),
            },
        )
        .await
        .expect("approves");

    // Simulate a row written before `approver_auth_time` existed (column is NULL).
    let mut stored = world.store.auth_request(requested.id).expect("stored");
    stored.approver_auth_time = None;
    world.store.put_auth_request(stored);

    let sign_in = device_sign_in(&world);
    let challenge = sign_in
        .challenge(requested.id, NEW_JKT)
        .await
        .expect("challenge");
    let tokens = tokens_of(sign_in.verify(&challenge, NEW_JKT).await.expect("signs in"));

    let claims = world
        .signer
        .verify(&tokens.access_token, world.env.now())
        .expect("valid token");
    assert_eq!(claims.auth_time, OffsetDateTime::UNIX_EPOCH);
    assert_eq!(claims.auth_time.unix_timestamp(), 0);

    // Refreshing preserves the epoch-0 auth_time too.
    world.env.clock.advance(Duration::minutes(2));
    let refreshed = world
        .refresh()
        .execute(&tokens.refresh_token, NEW_JKT)
        .await
        .expect("refreshes");
    let refreshed_claims = world
        .signer
        .verify(&refreshed.access_token, world.env.now())
        .expect("valid refreshed token");
    assert_eq!(refreshed_claims.auth_time, OffsetDateTime::UNIX_EPOCH);
}

#[tokio::test]
async fn an_approval_is_refused_when_the_session_ended_before_it_was_saved() {
    let (world, user, open) = account().await;
    let notices = FakeNotices::default();
    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");
    // The session was checked, then a password change or a rotation replaced the stamp.
    let held = world.store.stamp_of(user);
    world
        .store
        .set_security_stamp(user, uuid::Uuid::new_v4(), world.env.now())
        .await
        .expect("a new stamp");

    let refused = answer_approval(&world)
        .execute(
            &open,
            world.env.now(),
            held,
            requested.id,
            Answer::Approve {
                sealed_key: sealed_box(),
            },
        )
        .await;

    assert_eq!(refused, Err(AppError::Unauthorized));
    assert_eq!(
        world
            .store
            .auth_request(requested.id)
            .expect("stored")
            .state,
        ApprovalState::Pending
    );
}

#[tokio::test]
async fn the_sealed_key_is_not_handed_out_once_the_approving_session_has_ended() {
    let (world, user, open) = account().await;
    let notices = FakeNotices::default();
    let requested = request_approval(&world, &notices)
        .execute(input(EMAIL, public_key(7)))
        .await
        .expect("accepted");
    answer_approval(&world)
        .execute(
            &open,
            world.env.now(),
            world.store.stamp_of(open.user),
            requested.id,
            Answer::Approve {
                sealed_key: sealed_box(),
            },
        )
        .await
        .expect("approves");
    let poll = || async {
        poll_approval(&world)
            .execute(requested.id, NEW_JKT)
            .await
            .expect("polls")
    };
    assert!(matches!(poll().await, Poll::Approved { .. }));

    // "Sign out my other devices" with a new password moves the stamp.
    let before = world.store.user(user).expect("the account");
    let mut moved = before.clone();
    moved.security_stamp = uuid::Uuid::from_u128(1);
    world.store.put_user(moved);
    assert_eq!(poll().await, Poll::Expired);

    // So does signing the approving device out.
    world.store.put_user(before);
    assert!(matches!(poll().await, Poll::Approved { .. }));
    DeviceRepo::remove(&world.store, open.device)
        .await
        .expect("signed out");
    assert_eq!(poll().await, Poll::Expired);
}
