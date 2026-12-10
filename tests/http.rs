//! HTTP tests of the middleware, the confirmation handlers, the login helper, safe devices, and
//! the `TotpCode` rule.

mod common;

use common::{PASSWORD, current_code, user, user_with_two_factor};
use laracrust_two_factor::TwoFactorAuthenticatable;
use laravel::testing::prelude::*;
use laravel::time::ToSpan;

const JSON: (&str, &str) = ("accept", "application/json");

#[laravel::test(app = common::create)]
async fn require_middleware_redirects_users_without_two_factor(app: Application) {
    let user = user().await.unwrap();

    app.get("/requires-2fa")
        .acting_as(&user)
        .await
        .assert_redirect_to("/2fa/notice");

    app.get("/requires-2fa")
        .acting_as(&user)
        .header(JSON.0, JSON.1)
        .await
        .assert_status(403)
        .assert_json(serde_json::json!({
            "message": "You need to enable Two-Factor Authentication."
        }));
}

#[laravel::test(app = common::create)]
async fn require_middleware_passes_users_with_two_factor_and_guests(app: Application) {
    let user = user_with_two_factor().await.unwrap();

    app.get("/requires-2fa")
        .acting_as(&user)
        .await
        .assert_see("secret");
    app.get("/requires-2fa").await.assert_see("secret");
}

#[laravel::test(app = common::create)]
async fn confirm_middleware_asks_for_a_code_then_remembers_it(app: Application) {
    let user = user_with_two_factor().await.unwrap();

    let redirect = app.get("/confirms-2fa").acting_as(&user).await;
    redirect.assert_redirect_to("/2fa/confirm");

    app.get("/2fa/confirm")
        .acting_as(&user)
        .with_cookies_from(&redirect)
        .await
        .assert_ok()
        .assert_see("Confirm code")
        .assert_see("name=\"2fa_code\"");

    let confirmed = app
        .post("/2fa/confirm")
        .acting_as(&user)
        .with_cookies_from(&redirect)
        .form([("2fa_code", current_code(&user).await.as_str())])
        .await;
    confirmed.assert_redirect_to("http://localhost/confirms-2fa");

    app.get("/confirms-2fa")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .await
        .assert_see("secret");

    app.get("/forces-2fa")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .await
        .assert_redirect_to("/2fa/confirm");
}

#[laravel::test(app = common::create)]
async fn forced_confirmation_passes_once(app: Application) {
    let user = user_with_two_factor().await.unwrap();

    let redirect = app.get("/forces-2fa").acting_as(&user).await;
    redirect.assert_redirect_to("/2fa/confirm");

    let confirmed = app
        .post("/2fa/confirm")
        .acting_as(&user)
        .with_cookies_from(&redirect)
        .form([("2fa_code", current_code(&user).await.as_str())])
        .await;
    confirmed.assert_redirect_to("http://localhost/forces-2fa");

    let passed = app
        .get("/forces-2fa")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .await;
    passed.assert_see("secret");

    app.get("/forces-2fa")
        .acting_as(&user)
        .with_cookies_from(&passed)
        .await
        .assert_redirect_to("/2fa/confirm");
}

#[laravel::test(app = common::create)]
async fn confirm_middleware_expires_the_confirmation(app: Application) {
    let user = user_with_two_factor().await.unwrap();

    let confirmed = app
        .post("/2fa/confirm")
        .acting_as(&user)
        .form([("2fa_code", current_code(&user).await.as_str())])
        .await;

    app.travel(181.minutes());

    app.get("/confirms-2fa")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .await
        .assert_redirect_to("/2fa/confirm");
}

#[laravel::test(app = common::create)]
async fn confirm_middleware_answers_json_and_passes_users_without_two_factor(app: Application) {
    let enabled = user_with_two_factor().await.unwrap();

    app.get("/confirms-2fa")
        .acting_as(&enabled)
        .header(JSON.0, JSON.1)
        .await
        .assert_status(403)
        .assert_json(serde_json::json!({ "message": "Two-Factor Authentication is required." }));

    enabled.disable_two_factor_auth().await.unwrap();

    app.get("/confirms-2fa")
        .acting_as(&enabled)
        .await
        .assert_see("secret");
}

#[laravel::test(app = common::create)]
async fn confirm_handler_rejects_wrong_codes(app: Application) {
    let user = user_with_two_factor().await.unwrap();

    app.post("/2fa/confirm")
        .acting_as(&user)
        .header(JSON.0, JSON.1)
        .form([("2fa_code", "000000")])
        .await
        .assert_status(422)
        .assert_invalid(&["2fa_code"]);

    app.post("/2fa/confirm")
        .acting_as(&user)
        .header(JSON.0, JSON.1)
        .form([("2fa_code", current_code(&user).await.as_str())])
        .await
        .assert_ok()
        .assert_json(serde_json::json!({
            "message": "The 2FA code has been validated successfully."
        }));
}

#[laravel::test(app = common::create)]
async fn login_without_two_factor_logs_in(app: Application) {
    let user = user().await.unwrap();

    app.post("/login")
        .form([("email", "john@doe.com"), ("password", PASSWORD)])
        .await
        .assert_see("ok")
        .assert_authenticated_as(&user);

    app.post("/login")
        .form([("email", "john@doe.com"), ("password", "wrong")])
        .await
        .assert_see("failed")
        .assert_guest();
}

#[laravel::test(app = common::create)]
async fn login_asks_for_the_code_then_reuses_the_credentials(app: Application) {
    let user = user_with_two_factor().await.unwrap();

    let form = app
        .post("/login")
        .form([("email", "john@doe.com"), ("password", PASSWORD)])
        .await;

    form.assert_ok()
        .assert_see("name=\"2fa_code\"")
        .assert_dont_see("The Code is invalid or has expired.")
        .assert_session_present("_2fa_login")
        .assert_guest();

    let wrong = app
        .post("/login")
        .with_cookies_from(&form)
        .form([("2fa_code", "000000")])
        .await;

    wrong
        .assert_see("The Code is invalid or has expired.")
        .assert_guest();

    app.post("/login")
        .with_cookies_from(&wrong)
        .form([("2fa_code", current_code(&user).await.as_str())])
        .await
        .assert_see("ok")
        .assert_authenticated_as(&user);
}

#[laravel::test(app = common::create)]
async fn login_accepts_recovery_codes_and_answers_json(app: Application) {
    let user = user_with_two_factor().await.unwrap();
    let recovery = user.get_recovery_codes().await.unwrap().remove(0).code;

    app.post("/login")
        .header(JSON.0, JSON.1)
        .form([
            ("email", "john@doe.com"),
            ("password", PASSWORD),
            ("2fa_code", "000000"),
        ])
        .await
        .assert_status(422)
        .assert_invalid(&["2fa_code"]);

    app.post("/login")
        .form([
            ("email", "john@doe.com"),
            ("password", PASSWORD),
            ("2fa_code", recovery.as_str()),
        ])
        .await
        .assert_see("ok")
        .assert_authenticated_as(&user);
}

#[laravel::test(app = common::create_with_safe_devices)]
async fn safe_devices_skip_the_code(app: Application) {
    let user = user_with_two_factor().await.unwrap();

    let remembered = app
        .post("/login")
        .form([
            ("email", "john@doe.com"),
            ("password", PASSWORD),
            ("2fa_code", current_code(&user).await.as_str()),
            ("safe_device", "on"),
        ])
        .await;

    remembered
        .assert_see("ok")
        .assert_cookie_present("_2fa_remember");
    assert_eq!(user.safe_devices().await.unwrap().len(), 1);

    app.post("/login")
        .with_cookies_from(&remembered)
        .form([("email", "john@doe.com"), ("password", PASSWORD)])
        .await
        .assert_see("bypassed")
        .assert_authenticated_as(&user);

    app.travel(15.days());

    app.post("/login")
        .with_cookies_from(&remembered)
        .form([("email", "john@doe.com"), ("password", PASSWORD)])
        .await
        .assert_guest();
}

#[laravel::test(app = common::create)]
async fn totp_rule_checks_the_authenticated_user(app: Application) {
    let user = user_with_two_factor().await.unwrap();
    let recovery = user.get_recovery_codes().await.unwrap().remove(0).code;

    app.post("/check-code")
        .acting_as(&user)
        .header(JSON.0, JSON.1)
        .form([("code", "000000")])
        .await
        .assert_invalid(&["code"]);

    app.post("/check-code-only")
        .acting_as(&user)
        .header(JSON.0, JSON.1)
        .form([("code", recovery.as_str())])
        .await
        .assert_invalid(&["code"]);

    app.post("/check-code")
        .acting_as(&user)
        .form([("code", recovery.as_str())])
        .await
        .assert_see("valid");

    app.post("/check-code-only")
        .acting_as(&user)
        .form([("code", current_code(&user).await.as_str())])
        .await
        .assert_see("valid");
}

#[laravel::test(app = common::create_with_throttle)]
async fn throttle_middleware_asks_for_a_code_after_too_many_requests(app: Application) {
    let user = user_with_two_factor().await.unwrap();

    app.get("/2fa/throttle")
        .acting_as(&user)
        .await
        .assert_not_found();
    app.get("/requires-2fa")
        .acting_as(&user)
        .await
        .assert_see("secret");
    app.get("/requires-2fa")
        .acting_as(&user)
        .await
        .assert_see("secret");

    let throttled = app.get("/requires-2fa").acting_as(&user).await;
    throttled.assert_redirect_to("/2fa/throttle");

    app.get("/2fa/throttle")
        .acting_as(&user)
        .with_cookies_from(&throttled)
        .await
        .assert_see("Confirm code");

    let confirmed = app
        .post("/2fa/throttle")
        .acting_as(&user)
        .with_cookies_from(&throttled)
        .form([("2fa_code", current_code(&user).await.as_str())])
        .await;
    confirmed.assert_redirect_to("http://localhost/requires-2fa");

    for _ in 0..5 {
        app.get("/requires-2fa")
            .acting_as(&user)
            .with_cookies_from(&confirmed)
            .await
            .assert_see("secret");
    }

    // Guests and users without Two-Factor Authentication are never throttled.
    for _ in 0..5 {
        app.get("/requires-2fa").await.assert_see("secret");
    }
}

#[laravel::test(app = common::create_with_throttle)]
async fn notice_view_links_to_the_setup_page(app: Application) {
    app.get("/2fa/notice")
        .await
        .assert_ok()
        .assert_see("You need to enable Two-Factor Authentication.")
        .assert_see("/settings/2fa");
}
