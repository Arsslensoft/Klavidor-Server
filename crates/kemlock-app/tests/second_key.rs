//! The second device key at a refresh, a sign-in and an approval (`docs/crypto.md`, "Device
//! proofs: DPoP and the second device key"). The DPoP proof a second signature covers is any text
//! here: the API checks the header itself.

mod fakes;

use fakes::*;
use kemlock_app::devices::pq_proof::{DeviceProof, Purpose, Shown};
use kemlock_app::ports::{DeviceRepo, TokenRepo};
use kemlock_app::{AppError, SignedIn, TokenPair, b64url};
use kemlock_crypto::device_proof as wire;
use kemlock_domain::{DeviceId, UserId};
use time::Duration;
use uuid::Uuid;

const EMAIL: &str = "sam@example.org";
const JKT: &str = "jkt-1";
const DPOP: &str = "header.claims.signature";

/// The proof of the key made from `seed`, over `subject`.
fn proof(seed: u8, purpose: Purpose, subject: &[u8]) -> DeviceProof {
    let seed = [seed; wire::SEED_LEN];
    DeviceProof::new(
        wire::public_key(&seed).expect("a public key"),
        wire::sign(&seed, purpose, DPOP, subject).expect("a signature"),
    )
    .expect("the lengths")
}

fn hash_of(seed: u8) -> [u8; 32] {
    wire::key_hash(&wire::public_key(&[seed; wire::SEED_LEN]).expect("a public key"))
}

fn shown(proof: &DeviceProof) -> Option<Shown<'_>> {
    Some(Shown { proof, dpop: DPOP })
}

/// What a refresh of `tokens` signs: the 32 bytes of its refresh token.
fn subject_of(tokens: &TokenPair) -> Vec<u8> {
    b64url::decode(&tokens.refresh_token).expect("base64url")
}

async fn sign_in(world: &World, id: Option<DeviceId>) -> TokenPair {
    let mut info = device("Pixel");
    info.id = id;
    let SignedIn::Tokens(tokens) = sign_in_with(world, EMAIL, &PASSWORD, info, JKT)
        .await
        .expect("signs in")
    else {
        panic!("tokens expected");
    };
    tokens
}

/// A device signed in by a client that keeps no second key, as everyone signed in today.
async fn signed_in() -> (World, UserId, TokenPair) {
    let world = World::new().with_signups();
    let user = make_user(&world, EMAIL).await;
    let tokens = sign_in(&world, None).await;
    (world, user, tokens)
}

async fn refresh_with(
    world: &World,
    tokens: &TokenPair,
    seed: Option<u8>,
) -> Result<TokenPair, AppError> {
    let proof = seed.map(|seed| proof(seed, Purpose::Refresh, &subject_of(tokens)));
    world
        .refresh()
        .execute_proving(
            &tokens.refresh_token,
            JKT,
            None,
            proof.as_ref().and_then(shown),
        )
        .await
}

/// A session whose device enrolled the key of seed 1.
async fn enrolled() -> (World, UserId, TokenPair) {
    let (world, user, first) = signed_in().await;
    let next = refresh_with(&world, &first, Some(1)).await.expect("enrols");
    (world, user, next)
}

fn happened(world: &World, action: &str) -> usize {
    world
        .store
        .events()
        .iter()
        .filter(|event| event.action == action)
        .count()
}

#[tokio::test]
async fn an_old_device_enrols_at_refresh() {
    let (world, _user, first) = signed_in().await;
    assert_eq!(world.store.second_key_of(first.device), None);

    let second = refresh_with(&world, &first, Some(1))
        .await
        .expect("the refresh enrols");
    assert_eq!(world.store.second_key_of(first.device), Some(hash_of(1)));
    assert_eq!(happened(&world, "auth.second_key_enrolled"), 1);

    // The same key again only confirms it.
    refresh_with(&world, &second, Some(1))
        .await
        .expect("the next refresh");
    assert_eq!(happened(&world, "auth.second_key_enrolled"), 1);
}

#[tokio::test]
async fn an_enrolled_device_must_send_it() {
    let (world, _user, tokens) = enrolled().await;
    assert_eq!(
        refresh_with(&world, &tokens, None).await,
        Err(AppError::DeviceProofRequired)
    );
    assert_eq!(happened(&world, "auth.second_key_missing"), 1);
    // The refresh token was not used: the same one works with the proof.
    refresh_with(&world, &tokens, Some(1))
        .await
        .expect("the token is still good");
}

#[tokio::test]
async fn another_key_ends_the_session() {
    let (world, _user, tokens) = enrolled().await;
    assert_eq!(
        refresh_with(&world, &tokens, Some(2)).await,
        Err(AppError::DeviceProofMismatch)
    );
    assert!(world.store.refresh_tokens().is_empty());
    assert_eq!(happened(&world, "auth.second_key_mismatch"), 1);
    assert_eq!(world.store.second_key_of(tokens.device), Some(hash_of(1)));
    assert_eq!(
        refresh_with(&world, &tokens, Some(1)).await,
        Err(AppError::Unauthorized)
    );
}

#[tokio::test]
async fn a_wrong_signature_is_refused_and_costs_nothing() {
    let (world, _user, tokens) = signed_in().await;
    let bad = proof(1, Purpose::Refresh, &[0u8; 32]);
    // With no hash held: refused, and nothing enrolled.
    let refused = world
        .refresh()
        .execute_proving(&tokens.refresh_token, JKT, None, shown(&bad))
        .await;
    assert_eq!(refused, Err(AppError::DeviceProofInvalid));
    assert_eq!(world.store.second_key_of(tokens.device), None);
    let tokens = refresh_with(&world, &tokens, Some(1))
        .await
        .expect("the token is still good");

    // With a hash held: the same.
    let refused = world
        .refresh()
        .execute_proving(&tokens.refresh_token, JKT, None, shown(&bad))
        .await;
    assert_eq!(refused, Err(AppError::DeviceProofInvalid));
    refresh_with(&world, &tokens, Some(1))
        .await
        .expect("the token is still good");
}

#[tokio::test]
async fn a_proof_over_another_subject_is_refused() {
    let (world, _user, tokens) = signed_in().await;
    let subject = subject_of(&tokens);
    // Another token's bytes, another purpose, and another DPoP proof.
    let other_subject = proof(1, Purpose::Refresh, b"another token");
    let other_purpose = proof(1, Purpose::SignIn, &subject);
    let right = proof(1, Purpose::Refresh, &subject);
    let other_header = Some(Shown {
        proof: &right,
        dpop: "another.dpop.proof",
    });
    for sent in [shown(&other_subject), shown(&other_purpose), other_header] {
        assert_eq!(
            world
                .refresh()
                .execute_proving(&tokens.refresh_token, JKT, None, sent)
                .await,
            Err(AppError::DeviceProofInvalid)
        );
    }
    assert_eq!(world.store.second_key_of(tokens.device), None);
}

#[tokio::test]
async fn a_refresh_proof_does_not_work_as_an_approval() {
    let (world, user, tokens) = enrolled().await;
    let request = Uuid::from_u128(7);
    let sealed = [3u8; 80];
    let subject = [request.as_bytes().as_slice(), &sealed].concat();
    let check = async |sent: Option<Shown<'_>>| {
        world
            .sessions()
            .check_approval_proof(user, tokens.device, None, request, &sealed, sent)
            .await
    };

    let as_refresh = proof(1, Purpose::Refresh, &subject);
    assert_eq!(
        check(shown(&as_refresh)).await,
        Err(AppError::DeviceProofInvalid)
    );
    let approval = proof(1, Purpose::Approval, &subject);
    assert_eq!(check(shown(&approval)).await, Ok(()));
}

#[tokio::test]
async fn an_approval_takes_the_proof_of_a_device_that_has_a_key() {
    let (world, user, tokens) = enrolled().await;
    let family = world.store.refresh_tokens()[0].family;
    let request = Uuid::from_u128(7);
    let sealed = [3u8; 80];
    let subject = [request.as_bytes().as_slice(), &sealed].concat();
    let check = async |sent: Option<Shown<'_>>| {
        world
            .sessions()
            .check_approval_proof(user, tokens.device, Some(family), request, &sealed, sent)
            .await
    };

    assert_eq!(check(None).await, Err(AppError::DeviceProofRequired));
    assert!(!world.store.refresh_tokens().is_empty());
    let other = proof(2, Purpose::Approval, &subject);
    assert_eq!(
        check(shown(&other)).await,
        Err(AppError::DeviceProofMismatch)
    );
    // The session the access token named has ended.
    let left = TokenRepo::device_tokens(&world.store, tokens.device)
        .await
        .expect("tokens");
    assert!(left.is_empty());
}

#[tokio::test]
async fn an_approval_by_a_device_without_a_key_takes_none_and_enrols_none() {
    let (world, user, tokens) = signed_in().await;
    let request = Uuid::from_u128(7);
    let sealed = [3u8; 80];
    let subject = [request.as_bytes().as_slice(), &sealed].concat();
    let approval = proof(1, Purpose::Approval, &subject);
    for sent in [None, shown(&approval)] {
        world
            .sessions()
            .check_approval_proof(user, tokens.device, None, request, &sealed, sent)
            .await
            .expect("not required");
    }
    assert_eq!(world.store.second_key_of(tokens.device), None);
}

#[tokio::test]
async fn an_expired_session_never_enrols() {
    let (world, _user, tokens) = signed_in().await;
    world.env.clock.advance(Duration::days(30));
    assert_eq!(
        refresh_with(&world, &tokens, Some(1)).await,
        Err(AppError::SessionEnded("expired"))
    );
    assert_eq!(world.store.second_key_of(tokens.device), None);
}

#[tokio::test]
async fn another_dpop_key_is_judged_before_the_second_key() {
    let (world, _user, tokens) = enrolled().await;
    let bad = proof(2, Purpose::SignIn, b"nothing this request is about");
    assert_eq!(
        world
            .refresh()
            .execute_proving(&tokens.refresh_token, "jkt-thief", None, shown(&bad))
            .await,
        Err(AppError::SessionEnded("dpop-key-mismatch"))
    );
}

#[tokio::test]
async fn two_tabs_enrolling_at_once_end_with_one_key_and_no_sign_out() {
    let (world, _user, tokens) = signed_in().await;
    // The other tab's write lands between this one's check and its write.
    world
        .store
        .before_renewal_write(Meanwhile::Enrolled(hash_of(1)));
    let first = refresh_with(&world, &tokens, Some(1))
        .await
        .expect("goes on");
    // And both sent the same refresh token: the second is answered with the same successor.
    let again = refresh_with(&world, &tokens, Some(1))
        .await
        .expect("goes on");
    assert_eq!(first.refresh_token, again.refresh_token);
    assert_eq!(world.store.second_key_of(tokens.device), Some(hash_of(1)));
}

#[tokio::test]
async fn another_key_enrolled_meanwhile_ends_the_session() {
    let (world, _user, tokens) = signed_in().await;
    world
        .store
        .before_renewal_write(Meanwhile::Enrolled(hash_of(2)));
    assert_eq!(
        refresh_with(&world, &tokens, Some(1)).await,
        Err(AppError::DeviceProofMismatch)
    );
    assert!(world.store.refresh_tokens().is_empty());
}

#[tokio::test]
async fn a_key_enrolled_meanwhile_asks_a_request_without_a_proof_for_one() {
    let (world, _user, tokens) = signed_in().await;
    world
        .store
        .before_renewal_write(Meanwhile::Enrolled(hash_of(1)));
    assert_eq!(
        refresh_with(&world, &tokens, None).await,
        Err(AppError::DeviceProofRequired)
    );
    // The token was used by then; it is answered again for this device within its minute.
    refresh_with(&world, &tokens, Some(1))
        .await
        .expect("answered again");
}

#[tokio::test]
async fn a_device_signed_out_meanwhile_ends_the_session() {
    let (world, _user, tokens) = signed_in().await;
    world.store.before_renewal_write(Meanwhile::SignedOut);
    assert_eq!(
        refresh_with(&world, &tokens, Some(1)).await,
        Err(AppError::SessionEnded("signed-out"))
    );
}

#[tokio::test]
async fn a_write_reported_as_none_goes_on_where_no_key_is_held() {
    let (world, _user, tokens) = signed_in().await;
    world.store.before_renewal_write(Meanwhile::NotReported);
    refresh_with(&world, &tokens, Some(1))
        .await
        .expect("goes on");
    assert_eq!(world.store.second_key_of(tokens.device), None);
}

#[tokio::test]
async fn a_client_without_the_feature_keeps_working() {
    let (world, _user, mut tokens) = signed_in().await;
    for _ in 0..3 {
        world.env.clock.advance(Duration::days(1));
        tokens = refresh_with(&world, &tokens, None)
            .await
            .expect("refreshes");
    }
    assert_eq!(world.store.second_key_of(tokens.device), None);
    assert!(
        DeviceRepo::get(&world.store, tokens.device)
            .await
            .expect("read")
            .is_some()
    );
}

#[tokio::test]
async fn a_server_that_does_not_speak_for_the_account_enrols_nothing() {
    let (world, _user, tokens) = signed_in().await;
    world.store.speak_elsewhere(true);
    let next = refresh_with(&world, &tokens, Some(1))
        .await
        .expect("refreshes");
    assert_eq!(world.store.second_key_of(tokens.device), None);
    assert_eq!(happened(&world, "auth.second_key_enrolled"), 0);
    refresh_with(&world, &next, None)
        .await
        .expect("nothing is required");
}

#[tokio::test]
async fn a_phone_that_lost_its_key_signs_in_again() {
    let (mut world, _user, tokens) = enrolled().await;
    world.second_key = Some(hash_of(2));
    let again = sign_in(&world, Some(tokens.device)).await;
    assert_eq!(again.device, tokens.device);
    assert_eq!(world.store.second_key_of(again.device), Some(hash_of(2)));
    refresh_with(&world, &again, Some(2))
        .await
        .expect("the new key");
}

#[tokio::test]
async fn an_app_rolled_back_to_an_older_version_signs_in_and_refreshes() {
    let (mut world, _user, tokens) = enrolled().await;
    // A sign-in that proves no key clears the one held.
    world.second_key = None;
    let again = sign_in(&world, Some(tokens.device)).await;
    assert_eq!(world.store.second_key_of(again.device), None);
    refresh_with(&world, &again, None)
        .await
        .expect("refreshes without a proof");
}

#[tokio::test]
async fn a_sign_in_with_the_key_already_held_enrols_nothing() {
    let (mut world, _user, tokens) = enrolled().await;
    let before = happened(&world, "auth.second_key_enrolled");
    world.second_key = Some(hash_of(1));
    sign_in(&world, Some(tokens.device)).await;
    assert_eq!(happened(&world, "auth.second_key_enrolled"), before);
}
