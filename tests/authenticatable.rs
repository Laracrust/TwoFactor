//! Tests of the `TwoFactorAuthenticatable` trait over SQLite: enabling, codes, recovery codes,
//! safe devices, and events.

mod common;

use common::{User, current_code, user, user_with_two_factor};
use laracrust_two_factor::events::{
    TwoFactorDisabled, TwoFactorEnabled, TwoFactorRecoveryCodesDepleted,
    TwoFactorRecoveryCodesGenerated,
};
use laracrust_two_factor::{TwoFactorAuthenticatable, TwoFactorAuthentication};
use laravel::model::{Model, create};
use laravel::time::ToSpan;

#[laravel::test(app = common::create)]
async fn creates_a_pending_secret_with_label_and_config() -> laravel::Result<()> {
    let user = user().await?;

    let auth = user.create_two_factor_auth().await?;

    assert!(auth.is_disabled());
    assert!(!user.has_two_factor_enabled().await?);
    assert_eq!(auth.label, "Laravel:john@doe.com");
    assert_eq!(auth.shared_secret.len(), 32);
    assert_eq!((auth.digits, auth.seconds, auth.window), (6, 30, 1));
    assert!(
        auth.to_uri()
            .starts_with("otpauth://totp/Laravel%3Ajohn%40doe.com?issuer=Laravel")
    );
    assert!(auth.to_qr().contains("<svg"));
    assert_eq!(auth.to_string(), *auth.shared_secret);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn creating_again_replaces_the_secret_and_disables() -> laravel::Result<()> {
    let user = user_with_two_factor().await?;
    let before = user.two_factor_auth().await?.unwrap();

    let after = user.create_two_factor_auth().await?;

    assert_eq!(before.id, after.id);
    assert_ne!(*before.shared_secret, *after.shared_secret);
    assert!(after.is_disabled());
    assert!(after.recovery_codes.is_none());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn confirms_and_enables_with_recovery_codes_and_events() -> laravel::Result<()> {
    let events = laravel::event::fake();
    let user = user().await?;
    user.create_two_factor_auth().await?;

    assert!(!user.confirm_two_factor_auth("000000x").await?);
    assert!(
        user.confirm_two_factor_auth(&current_code(&user).await)
            .await?
    );

    assert!(user.has_two_factor_enabled().await?);
    let codes = user.get_recovery_codes().await?;
    assert_eq!(codes.len(), 10);
    assert!(
        codes
            .iter()
            .all(|code| code.code.len() == 8 && code.used_at.is_none())
    );
    assert!(
        codes
            .iter()
            .all(|code| code.code == code.code.to_ascii_uppercase())
    );

    events.assert_dispatched::<TwoFactorEnabled<User>>();
    events.assert_dispatched::<TwoFactorRecoveryCodesGenerated<User>>();

    // Already enabled: confirming again passes without checking the code.
    assert!(user.confirm_two_factor_auth("anything").await?);

    Ok(())
}

#[laravel::test(app = common::create_without_recovery)]
async fn does_not_generate_recovery_codes_when_disabled() -> laravel::Result<()> {
    let user = user_with_two_factor().await?;

    assert!(user.has_two_factor_enabled().await?);
    assert!(user.get_recovery_codes().await?.is_empty());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn rejects_reused_codes() -> laravel::Result<()> {
    let user = user_with_two_factor().await?;
    let code = current_code(&user).await;

    assert!(user.validate_two_factor_code(Some(&code), false).await?);
    assert!(!user.validate_two_factor_code(Some(&code), false).await?);
    assert!(!user.validate_two_factor_code(None, true).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn rejects_codes_outside_the_window(app: laravel::Application) -> laravel::Result<()> {
    let user = user_with_two_factor().await?;
    let code = current_code(&user).await;

    app.travel(61.seconds());

    assert!(!user.validate_two_factor_code(Some(&code), false).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn uses_recovery_codes_once_and_reports_depletion() -> laravel::Result<()> {
    let events = laravel::event::fake();
    let user = user_with_two_factor().await?;
    let codes = user.get_recovery_codes().await?;

    assert!(
        !user
            .validate_two_factor_code(Some(&codes[0].code), false)
            .await?
    );
    assert!(
        user.validate_two_factor_code(Some(&codes[0].code), true)
            .await?
    );
    assert!(
        !user
            .validate_two_factor_code(Some(&codes[0].code), true)
            .await?
    );
    assert!(user.get_recovery_codes().await?[0].used_at.is_some());

    events.assert_not_dispatched::<TwoFactorRecoveryCodesDepleted<User>>();

    for code in &codes[1..] {
        assert!(
            user.validate_two_factor_code(Some(&code.code), true)
                .await?
        );
    }

    events.assert_dispatched::<TwoFactorRecoveryCodesDepleted<User>>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn regenerates_recovery_codes() -> laravel::Result<()> {
    let user = user_with_two_factor().await?;
    let before = user.get_recovery_codes().await?;

    let after = user.generate_recovery_codes().await?;

    assert_eq!(after, user.get_recovery_codes().await?);
    assert_ne!(before, after);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn disables_and_deletes_the_data() -> laravel::Result<()> {
    let events = laravel::event::fake();
    let user = user_with_two_factor().await?;

    user.disable_two_factor_auth().await?;

    assert!(!user.has_two_factor_enabled().await?);
    assert!(user.two_factor_auth().await?.is_none());
    assert!(user.get_recovery_codes().await?.is_empty());
    events.assert_dispatched::<TwoFactorDisabled<User>>();

    Ok(())
}

#[laravel::test(app = common::create_without_issuer)]
async fn fails_without_issuer() -> laravel::Result<()> {
    let user = user().await?;

    let error = user.create_two_factor_auth().await.unwrap_err();

    assert_eq!(error.to_string(), "The TOTP issuer cannot be empty.");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn rejects_a_second_row_for_the_same_user() -> laravel::Result<()> {
    let user = user().await?;
    user.create_two_factor_auth().await?;

    let duplicate = create!(TwoFactorAuthentication {
        authenticatable_type: User::META.morph,
        authenticatable_id: user.id,
        shared_secret: "ABCD",
        label: "x",
    })
    .await;

    assert!(duplicate.is_err());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn rejects_a_recovery_code_already_claimed() -> laravel::Result<()> {
    let user = user_with_two_factor().await?;
    let code = user.get_recovery_codes().await?[0].code.clone();
    let id = user.two_factor_auth().await?.unwrap().id;

    laravel::cache::add(&format!("2fa.code|{id}|{code}"), true, 60.seconds()).await?;

    assert!(!user.validate_two_factor_code(Some(&code), true).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn accepts_recovery_codes_in_lower_case() -> laravel::Result<()> {
    let user = user_with_two_factor().await?;
    let code = user.get_recovery_codes().await?[0]
        .code
        .to_ascii_lowercase();

    assert!(user.validate_two_factor_code(Some(&code), true).await?);

    Ok(())
}

#[laravel::test(app = common::create_with_colon_issuer)]
async fn strips_colons_from_the_issuer() -> laravel::Result<()> {
    let user = user().await?;

    let auth = user.create_two_factor_auth().await?;

    assert_eq!(auth.label, "Acme Portal:john@doe.com");
    assert!(auth.to_uri().contains("issuer=Acme%20Portal"));

    Ok(())
}
