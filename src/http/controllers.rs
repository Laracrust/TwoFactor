//! Handlers of the code confirmation pages, like PHP's `ConfirmTwoFactorCodeController` and
//! `ThrottlesTwoFactorCodeController`.
//!
//! Route them yourself on the `web` group, naming your user type on the posting handlers:
//!
//! ```ignore
//! use laracrust_two_factor::http::controllers;
//!
//! route.get("/2fa/confirm", controllers::confirm_form);
//! route.post("/2fa/confirm", controllers::confirm::<User>);
//! route.get("/2fa/throttle", controllers::throttle_form);
//! route.post("/2fa/throttle", controllers::throttle_confirm::<User>);
//! ```
//!
//! The posting handlers take the code from the `2fa_code` field, extract `Authenticated<U>` so
//! guests are sent to the login page, and redirect to the intended page or answer JSON clients.

use laravel::auth::Authenticated;
use laravel::http::{IntoResponse, Redirect, Request, Response, StatusCode};
use laravel::validation::InvalidInput;
use laravel::view::{View, data, view};

use crate::authenticatable::TwoFactorAuthenticatable;
use crate::config::TwoFactorConfig;
use crate::http::middleware::{
    INTENDED, confirm_expires_key, confirm_forced_key, json_message, throttle_expires_key,
    throttle_flag_key,
};
use crate::messages;
use crate::two_factor::{code_of, input_of};

/// Request field holding the code on the package's forms.
const INPUT: &str = "2fa_code";

/// Renders the `two-factor::confirm` form.
pub async fn confirm_form() -> View {
    view("two-factor::confirm", data! { input => INPUT })
}

/// Confirms the code and remembers the confirmation for `confirm.time` minutes.
///
/// # Errors
///
/// Fails with a validation error on `2fa_code` when the code is missing or wrong.
pub async fn confirm<U: TwoFactorAuthenticatable>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    validate_code(&user, &request).await?;

    let config = laravel::config();
    let config = config.section::<TwoFactorConfig>();

    // `None` remembers the confirmation for the whole session, like PHP's `INF`.
    let expires_at = config.confirm.time.map_or(i64::MAX, |minutes| {
        laravel::now().timestamp().as_second() + minutes * 60
    });

    request
        .session()?
        .put(&confirm_expires_key(config), expires_at);
    request.session()?.flash(&confirm_forced_key(config), true);

    success(&request)
}

/// Renders the `two-factor::confirm` form for throttled users, or `404` for everybody else.
///
/// # Errors
///
/// Fails when the route has no session.
pub async fn throttle_form(request: Request) -> laravel::Result<Response> {
    let config = laravel::config();
    let throttled = request
        .session()?
        .has(&throttle_flag_key(config.section::<TwoFactorConfig>()));

    Ok(if throttled {
        confirm_form().await.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    })
}

/// Confirms the code of a throttled user, letting them through for `throttle.lifetime` minutes.
///
/// # Errors
///
/// Fails with `404` when the user isn't throttled, and with a validation error on `2fa_code` when
/// the code is missing or wrong.
pub async fn throttle_confirm<U: TwoFactorAuthenticatable>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let config = laravel::config();
    let config = config.section::<TwoFactorConfig>();
    let session = request.session()?;

    if !session.has(&throttle_flag_key(config)) {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }

    validate_code(&user, &request).await?;

    session.forget(&throttle_flag_key(config));
    session.put(
        &throttle_expires_key(config),
        laravel::now().timestamp().as_second() + config.throttle.lifetime * 60,
    );

    crate::ThrottleWithTwoFactor::<U>::clear_attempts(&request).await?;

    success(&request)
}

/// Fails with a validation error on `2fa_code` unless it holds a valid code or recovery code.
async fn validate_code<U: TwoFactorAuthenticatable>(
    user: &U,
    request: &Request,
) -> laravel::Result<()> {
    let code = code_of(&input_of(request), INPUT);

    if user.validate_two_factor_code(code.as_deref(), true).await? {
        Ok(())
    } else {
        Err(InvalidInput::new().with(INPUT, messages::TOTP_CODE).into())
    }
}

/// Answers JSON clients with the success message, and redirects browsers to the intended page.
fn success(request: &Request) -> laravel::Result<Response> {
    if request.expects_json() {
        return Ok(json_message(StatusCode::OK, messages::SUCCESS));
    }

    let intended = request.session()?.pull::<String>(INTENDED);

    Ok(Redirect::to(intended.unwrap_or_else(|| "/".to_owned())).into_response())
}
