//! Laravel Rust service provider wiring the configuration, views, migration, and the response of
//! [`TwoFactorError::CodeRequired`].

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::{IntoResponse, Json, Redirect, Request, Response, StatusCode};
use laravel::validation::InvalidInput;
use laravel::view::{data, view};
use serde_json::json;

use crate::config::TwoFactorConfig;
use crate::error::TwoFactorError;
use crate::messages;

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers [`TwoFactorConfig`], the `two-factor` views, the `two_factor_authentications`
/// migration, and the response of [`TwoFactorError::CodeRequired`].
///
/// ```no_run
/// use laracrust_two_factor::TwoFactorServiceProvider;
/// use laravel::Application;
///
/// Application::configure().with_providers(|providers| {
///     providers.add(TwoFactorServiceProvider);
/// });
/// ```
pub struct TwoFactorServiceProvider;

impl ServiceProvider for TwoFactorServiceProvider {
    /// Populates [`TwoFactorConfig`] from `OTP_TOTP_ISSUER` and `OTP_THROTTLE`.
    ///
    /// Applications override any field afterward with `config.section_mut::<TwoFactorConfig>()`.
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(TwoFactorConfig::from_env(env));
    }

    /// Embeds the views under `two-factor::`, adds the migration, and renders the login code form.
    fn register(&self, app: &mut Registrar) {
        app.views()
            .namespace("two-factor", laravel::embed!("resources/views"));

        app.migrations().add(migrations());

        app.errors().render(render_code_required);
    }
}

/// Renders [`TwoFactorError::CodeRequired`], like the response PHP's login helper throws.
///
/// JSON clients get `422` with the message on the code field; browsers get a redirect with the
/// error flashed when a redirect path is set, or else the code form view.
fn render_code_required(
    error: &TwoFactorError,
    request: &Request,
    _status: StatusCode,
) -> Option<Response> {
    let TwoFactorError::CodeRequired {
        input,
        message,
        view: name,
        redirect,
    } = error
    else {
        return None;
    };

    if request.wants_json() {
        let message = if message.is_empty() {
            messages::REQUIRED
        } else {
            message
        };

        let body = json!({ "message": message, "errors": { input.as_str(): [message] } });

        return Some((StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response());
    }

    let mut errors = InvalidInput::new();
    if !message.is_empty() {
        errors.add(input.as_str(), message.as_str());
    }

    Some(match redirect {
        Some(path) => Redirect::to(path.clone())
            .with_errors(&errors)
            .into_response(),
        None => view(name.clone(), data! { input => input, message => message }).into_response(),
    })
}
