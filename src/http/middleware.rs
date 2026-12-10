//! Route middleware that require, confirm, or throttle with Two-Factor Authentication.
//!
//! Each middleware is generic over the user model, since the package can't know it, and only acts
//! on authenticated users of that type; guests pass through untouched.

use std::marker::PhantomData;

use laravel::http::{
    IntoResponse, Json, Middleware, Next, Redirect, Request, Response, StatusCode,
};
use laravel::rate_limit::{self, Limit};
use laravel::time::ToSpan;
use serde_json::json;

use crate::authenticatable::TwoFactorAuthenticatable;
use crate::config::TwoFactorConfig;
use crate::messages;

/// Session key Laravel's `Redirect::intended` reads, the same as PHP Laravel's.
pub(crate) const INTENDED: &str = "url.intended";

/// Returns `{"message": message}` with `status`, the JSON response of the PHP middleware.
pub(crate) fn json_message(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "message": message }))).into_response()
}

/// Returns the session key holding when the last confirmation expires.
pub(crate) fn confirm_expires_key(config: &TwoFactorConfig) -> String {
    format!("{}.confirm.expires_at", config.confirm.key)
}

/// Returns the session key flagging a confirmation that a forced route may consume once.
pub(crate) fn confirm_forced_key(config: &TwoFactorConfig) -> String {
    format!("{}.confirm.forced", config.confirm.key)
}

/// Returns the session key holding when the throttling bypass expires.
pub(crate) fn throttle_expires_key(config: &TwoFactorConfig) -> String {
    format!("{}.expires_at", config.throttle.session_key)
}

/// Returns the session key flagging a user redirected by the throttling middleware.
pub(crate) fn throttle_flag_key(config: &TwoFactorConfig) -> String {
    format!("{}.throttled", config.throttle.session_key)
}

/// Returns the rate limiter key of `request`.
fn throttle_key(config: &TwoFactorConfig, request: &Request) -> String {
    format!(
        "{}{}",
        config.throttle.prefix,
        (config.throttle.key)(request)
    )
}

/// Sends users without Two-Factor Authentication enabled to a notice page, like PHP's
/// `2fa.enabled` middleware.
///
/// JSON clients get `403` with a message instead. Point the redirect at a route rendering the
/// `two-factor::notice` view:
///
/// ```ignore
/// use laracrust_two_factor::RequireTwoFactorEnabled;
///
/// route.middleware(RequireTwoFactorEnabled::<User>::new()).group(|route| {
///     route.get("/system/settings", settings::show);
/// });
/// ```
pub struct RequireTwoFactorEnabled<U> {
    /// Path users without Two-Factor Authentication are redirected to.
    redirect: String,
    /// The user type the middleware resolves.
    user: PhantomData<fn() -> U>,
}

impl<U> RequireTwoFactorEnabled<U> {
    /// Redirects to `/2fa/notice`.
    pub fn new() -> Self {
        Self::redirect_to("/2fa/notice")
    }

    /// Redirects to another path, like the PHP `2fa.enabled:route` parameter.
    pub fn redirect_to(path: impl Into<String>) -> Self {
        Self {
            redirect: path.into(),
            user: PhantomData,
        }
    }
}

impl<U> Default for RequireTwoFactorEnabled<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: TwoFactorAuthenticatable> Middleware for RequireTwoFactorEnabled<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let enabled = match request.user::<U>().await? {
            Some(user) => user.has_two_factor_enabled().await?,
            None => true,
        };

        if enabled {
            return Ok(next.run(request).await);
        }

        Ok(if request.expects_json() {
            json_message(StatusCode::FORBIDDEN, messages::ENABLE)
        } else {
            Redirect::to(self.redirect.clone()).into_response()
        })
    }
}

/// Asks users with Two-Factor Authentication enabled to confirm a code before entering the route,
/// like PHP's `2fa.confirm` middleware.
///
/// A confirmation is remembered for the configured `confirm.time`; [`Self::force`] asks every
/// time. Guests are redirected to the confirmation page after storing the intended URL, and JSON
/// clients get `403`. Users without Two-Factor Authentication pass, so combine it with
/// [`RequireTwoFactorEnabled`] to make confirming mandatory:
///
/// ```ignore
/// use laracrust_two_factor::{ConfirmTwoFactorCode, RequireTwoFactorEnabled};
///
/// route
///     .middleware(RequireTwoFactorEnabled::<User>::new())
///     .middleware(ConfirmTwoFactorCode::<User>::new())
///     .group(|route| {
///         route.get("/api/token", tokens::show);
///     });
/// ```
pub struct ConfirmTwoFactorCode<U> {
    /// Path of the confirmation form.
    redirect: String,
    /// Whether every request asks for a code, ignoring previous confirmations.
    force: bool,
    /// The user type the middleware resolves.
    user: PhantomData<fn() -> U>,
}

impl<U> ConfirmTwoFactorCode<U> {
    /// Redirects to `/2fa/confirm` and remembers confirmations.
    pub fn new() -> Self {
        Self::redirect_to("/2fa/confirm")
    }

    /// Redirects to another path, like the PHP `2fa.confirm:route` parameter.
    pub fn redirect_to(path: impl Into<String>) -> Self {
        Self {
            redirect: path.into(),
            force: false,
            user: PhantomData,
        }
    }

    /// Asks for a code on every visit; each confirmation lets one request through.
    #[must_use]
    pub fn force(mut self) -> Self {
        self.force = true;
        self
    }
}

impl<U> Default for ConfirmTwoFactorCode<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: TwoFactorAuthenticatable> ConfirmTwoFactorCode<U> {
    /// Returns whether the session holds a confirmation that hasn't expired.
    fn recently_confirmed(&self, request: &Request) -> laravel::Result<bool> {
        let config = laravel::config();
        let config = config.section::<TwoFactorConfig>();

        // A forced route spends the one-time pass a confirmation left behind.
        if self.force {
            return Ok(request
                .session()?
                .pull::<bool>(&confirm_forced_key(config))
                .is_some());
        }

        let expires_at = request.session()?.get::<i64>(&confirm_expires_key(config));

        Ok(expires_at
            .is_some_and(|expires_at| expires_at >= laravel::now().timestamp().as_second()))
    }
}

impl<U: TwoFactorAuthenticatable> Middleware for ConfirmTwoFactorCode<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let required = match request.user::<U>().await? {
            Some(user) => user.has_two_factor_enabled().await?,
            None => false,
        };

        if !required || self.recently_confirmed(&request)? {
            return Ok(next.run(request).await);
        }

        if request.expects_json() {
            return Ok(json_message(StatusCode::FORBIDDEN, messages::REQUIRED));
        }

        // Like PHP's `redirectGuest`, come back to this page after confirming.
        if request.method() == laravel::http::Method::GET {
            request.session()?.put(INTENDED, request.full_url());
        }

        Ok(Redirect::to(self.redirect.clone()).into_response())
    }
}

/// Asks users with Two-Factor Authentication enabled to confirm a code once they make too many
/// requests, like PHP's global `ThrottleWithTwoFactor` middleware.
///
/// Runs only while `throttle.enabled` is set (`OTP_THROTTLE`). Register it on the `web` group,
/// since the package can't know the user type:
///
/// ```ignore
/// use laracrust_two_factor::ThrottleWithTwoFactor;
///
/// Application::configure().with_middleware(|middleware, _| {
///     middleware.web(|web| web.append(ThrottleWithTwoFactor::<User>::new()));
/// });
/// ```
///
/// After `throttle.tries` requests within `throttle.decay` seconds, the user is redirected to
/// `throttle.redirect`, where [`throttle_form`](crate::http::controllers::throttle_form) asks for a
/// code. A valid code lets the user through for `throttle.lifetime` minutes.
pub struct ThrottleWithTwoFactor<U> {
    /// The user type the middleware resolves.
    user: PhantomData<fn() -> U>,
}

impl<U> ThrottleWithTwoFactor<U> {
    /// Builds the middleware; the `throttle` configuration controls it at runtime.
    pub const fn new() -> Self {
        Self { user: PhantomData }
    }

    /// Clears the request counter of `request`, like PHP's `clearAttempts()`.
    ///
    /// # Errors
    ///
    /// Fails when the rate limiter's cache store fails.
    pub async fn clear_attempts(request: &Request) -> laravel::Result<()> {
        let config = laravel::config();
        rate_limit::clear(&throttle_key(config.section::<TwoFactorConfig>(), request)).await
    }
}

impl<U> Default for ThrottleWithTwoFactor<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: TwoFactorAuthenticatable> Middleware for ThrottleWithTwoFactor<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = laravel::config();
        let config = config.section::<TwoFactorConfig>();

        // The confirmation form itself must never redirect to itself.
        if !config.throttle.enabled || request.path() == config.throttle.redirect {
            return Ok(next.run(request).await);
        }

        let Some(user) = request.user::<U>().await? else {
            return Ok(next.run(request).await);
        };

        if !(config.throttle.should_throttle)(&request) || !user.has_two_factor_enabled().await? {
            return Ok(next.run(request).await);
        }

        let session = request.session()?;
        let now = laravel::now().timestamp().as_second();

        // A recent confirmation bypasses throttling until it expires.
        if session
            .get::<i64>(&throttle_expires_key(config))
            .is_some_and(|expires_at| expires_at > now)
        {
            return Ok(next.run(request).await);
        }

        let key = throttle_key(config, &request);
        let limit = Limit::per(config.throttle.tries, config.throttle.decay.seconds());

        if rate_limit::attempt(&key, limit).await?.is_err() {
            session.put(&throttle_flag_key(config), true);
            if request.method() == laravel::http::Method::GET {
                session.put(INTENDED, request.full_url());
            }
            return Ok(Redirect::to(config.throttle.redirect.clone()).into_response());
        }

        Ok(next.run(request).await)
    }
}
