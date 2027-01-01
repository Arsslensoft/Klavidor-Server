mod fakes;

use fakes::*;
use kemlock_app::AppError;
use kemlock_app::ports::{SecretSeal, TwoFactorMethod};
use kemlock_app::sealed::bound_purpose;
use kemlock_domain::UserId;

#[tokio::test]
async fn enrolling_stores_a_sealed_secret_that_is_not_yet_enabled() {
    let world = World::new().with_signups();
    let user = make_user(&world, "sam@example.org").await;

    let enrolment = world
        .enrol_totp()
        .execute(user)
        .await
        .expect("enrolment works");
    assert_eq!(enrolment.secret.len(), 32, "20 bytes in base32");
    assert!(
        enrolment
            .secret
            .chars()
            .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c))
    );
    assert!(
        enrolment
            .uri
            .starts_with("otpauth://totp/Klavidor:sam%40example.org?secret=")
    );
    assert!(enrolment.uri.contains(&enrolment.secret));
    assert!(enrolment.uri.contains("issuer=Klavidor"));

    let rows = world.store.two_factor_of(user);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].method, TwoFactorMethod::Totp);
    assert!(!rows[0].enabled);
    // Sealed: the stored bytes are not the 20-byte secret itself.
    assert!(rows[0].sealed_secret.len() > 20);
    assert!(
        world
            .seal
            .open(&bound_purpose("totp", user), &rows[0].sealed_secret)
            .is_ok()
    );
    // Bound to the account: not the bare purpose, another purpose or another account.
    assert!(world.seal.open("totp", &rows[0].sealed_secret).is_err());
    assert!(world.seal.open("webauthn", &rows[0].sealed_secret).is_err());
    assert!(
        world
            .seal
            .open(
                &bound_purpose("totp", UserId::random()),
                &rows[0].sealed_secret
            )
            .is_err()
    );
}

#[tokio::test]
async fn enrolling_again_before_confirming_replaces_the_secret() {
    let world = World::new().with_signups();
    let user = make_user(&world, "sam@example.org").await;
    let first = world.enrol_totp().execute(user).await.expect("first");
    let second = world.enrol_totp().execute(user).await.expect("second");
    assert_ne!(first.secret, second.secret);
    assert_eq!(world.store.two_factor_of(user).len(), 1);
}

#[tokio::test]
async fn a_right_code_enables_the_method() {
    let world = World::new().with_signups();
    let user = make_user(&world, "sam@example.org").await;
    world
        .enrol_totp()
        .execute(user)
        .await
        .expect("enrolment works");

    let started = world.store.two_factor_of(user)[0].created_at;
    world.env.clock.advance(time::Duration::hours(1));
    let code = totp_code(&world, user);
    world
        .confirm_totp()
        .execute(user, &code)
        .await
        .expect("a right code confirms");
    let row = world.store.two_factor_of(user)[0].clone();
    assert!(row.enabled);
    // It is on from the confirmation, whenever its setup began.
    assert_eq!(row.created_at, started + time::Duration::hours(1));
}

#[tokio::test]
async fn a_wrong_code_leaves_it_disabled() {
    let world = World::new().with_signups();
    let user = make_user(&world, "sam@example.org").await;
    world
        .enrol_totp()
        .execute(user)
        .await
        .expect("enrolment works");

    let right = totp_code(&world, user);
    let wrong = if right == "000000" {
        "000001"
    } else {
        "000000"
    };
    assert_eq!(
        world.confirm_totp().execute(user, wrong).await,
        Err(AppError::Unauthorized)
    );
    assert!(!world.store.two_factor_of(user)[0].enabled);
}

#[tokio::test]
async fn confirming_without_an_enrolment_finds_nothing() {
    let world = World::new().with_signups();
    let user = make_user(&world, "sam@example.org").await;
    assert_eq!(
        world.confirm_totp().execute(user, "123456").await,
        Err(AppError::NotFound)
    );
}

#[tokio::test]
async fn a_confirmed_method_can_not_be_replaced_by_a_new_enrolment() {
    let world = World::new().with_signups();
    let user = make_user(&world, "sam@example.org").await;
    world
        .enrol_totp()
        .execute(user)
        .await
        .expect("enrolment works");
    let code = totp_code(&world, user);
    world
        .confirm_totp()
        .execute(user, &code)
        .await
        .expect("confirmed");

    assert_eq!(
        world.enrol_totp().execute(user).await.map(|_| ()),
        Err(AppError::Duplicate)
    );
}

#[tokio::test]
async fn a_code_for_the_next_step_still_passes() {
    // TOTP allows one step either side, so a slightly slow phone still works.
    let world = World::new().with_signups();
    let user = make_user(&world, "sam@example.org").await;
    world
        .enrol_totp()
        .execute(user)
        .await
        .expect("enrolment works");
    let code = totp_code(&world, user);
    world.env.clock.advance(time::Duration::seconds(30));
    world
        .confirm_totp()
        .execute(user, &code)
        .await
        .expect("the previous step's code is accepted");
}

/// A store whose account removes its authenticator in the middle of a confirmation: after the
/// confirmation read the enrolment, before it wrote anything.
#[derive(Clone)]
struct RemovesAfterReading(FakeStore);

impl kemlock_app::ports::TwoFactorRepo for RemovesAfterReading {
    async fn list(
        &self,
        user: UserId,
    ) -> Result<Vec<kemlock_app::ports::TwoFactor>, kemlock_app::ports::StoreError> {
        let read = self.0.list(user).await?;
        kemlock_app::ports::TwoFactorRepo::remove(&self.0, user, TwoFactorMethod::Totp).await?;
        Ok(read)
    }

    async fn put(
        &self,
        two_factor: &kemlock_app::ports::TwoFactor,
    ) -> Result<(), kemlock_app::ports::StoreError> {
        kemlock_app::ports::TwoFactorRepo::put(&self.0, two_factor).await
    }

    async fn accept_totp_step(
        &self,
        user: UserId,
        step: u64,
    ) -> Result<bool, kemlock_app::ports::StoreError> {
        kemlock_app::ports::TwoFactorRepo::accept_totp_step(&self.0, user, step).await
    }

    async fn remove(
        &self,
        user: UserId,
        method: TwoFactorMethod,
    ) -> Result<(), kemlock_app::ports::StoreError> {
        kemlock_app::ports::TwoFactorRepo::remove(&self.0, user, method).await
    }

    async fn replace_if_sealed(
        &self,
        from: &[u8],
        to: &kemlock_app::ports::TwoFactor,
    ) -> Result<bool, kemlock_app::ports::StoreError> {
        kemlock_app::ports::TwoFactorRepo::replace_if_sealed(&self.0, from, to).await
    }
}

#[tokio::test]
async fn confirming_does_not_bring_back_an_authenticator_removed_in_the_meantime() {
    let world = World::new().with_signups();
    let user = make_user(&world, "sam@example.org").await;
    world
        .enrol_totp()
        .execute(user)
        .await
        .expect("enrolment works");
    let code = totp_code(&world, user);

    let racing = kemlock_app::ConfirmTotp {
        two_factor: RemovesAfterReading(world.store.clone()),
        seal: world.seal.clone(),
        totp: world.totp.clone(),
        env: world.env.clone(),
    };
    assert!(matches!(
        racing.execute(user, &code).await,
        Err(AppError::Invalid(_))
    ));
    assert!(
        world.store.two_factor_of(user).is_empty(),
        "the removal stands"
    );
}

/// A store whose authenticator is confirmed by another request right after a plain read of it,
/// and just before any locked edit.
#[derive(Clone)]
struct ConfirmsMeanwhile(FakeStore);

impl ConfirmsMeanwhile {
    async fn confirm(&self, user: UserId) -> Result<(), kemlock_app::ports::StoreError> {
        for mut row in self.0.two_factor_of(user) {
            row.enabled = true;
            kemlock_app::ports::TwoFactorRepo::put(&self.0, &row).await?;
        }
        Ok(())
    }
}

impl kemlock_app::ports::TwoFactorRepo for ConfirmsMeanwhile {
    async fn list(
        &self,
        user: UserId,
    ) -> Result<Vec<kemlock_app::ports::TwoFactor>, kemlock_app::ports::StoreError> {
        let read = self.0.list(user).await?;
        self.confirm(user).await?;
        Ok(read)
    }

    async fn put(
        &self,
        two_factor: &kemlock_app::ports::TwoFactor,
    ) -> Result<(), kemlock_app::ports::StoreError> {
        kemlock_app::ports::TwoFactorRepo::put(&self.0, two_factor).await
    }

    async fn update_method<R, E, F>(
        &self,
        user: UserId,
        method: TwoFactorMethod,
        edit: F,
    ) -> Result<R, E>
    where
        F: FnOnce(
                Option<kemlock_app::ports::TwoFactor>,
            ) -> Result<(kemlock_app::ports::TwoFactorWrite, R), E>
            + Send,
        R: Send,
        E: From<kemlock_app::ports::StoreError> + Send,
    {
        self.confirm(user).await.map_err(E::from)?;
        self.0.update_method(user, method, edit).await
    }

    async fn accept_totp_step(
        &self,
        user: UserId,
        step: u64,
    ) -> Result<bool, kemlock_app::ports::StoreError> {
        kemlock_app::ports::TwoFactorRepo::accept_totp_step(&self.0, user, step).await
    }

    async fn remove(
        &self,
        user: UserId,
        method: TwoFactorMethod,
    ) -> Result<(), kemlock_app::ports::StoreError> {
        kemlock_app::ports::TwoFactorRepo::remove(&self.0, user, method).await
    }
}

#[tokio::test]
async fn enrolling_does_not_replace_an_authenticator_confirmed_in_the_meantime() {
    let world = World::new().with_signups();
    let user = make_user(&world, "sam@example.org").await;
    world
        .enrol_totp()
        .execute(user)
        .await
        .expect("enrolment works");
    let first = world.store.two_factor_of(user)[0].sealed_secret.clone();

    let racing = kemlock_app::EnrolTotp {
        users: world.store.clone(),
        two_factor: ConfirmsMeanwhile(world.store.clone()),
        seal: world.seal.clone(),
        env: world.env.clone(),
    };
    assert_eq!(racing.execute(user).await, Err(AppError::Duplicate));
    let rows = world.store.two_factor_of(user);
    assert!(rows[0].enabled, "the confirmed authenticator stays on");
    assert_eq!(rows[0].sealed_secret, first);
}
