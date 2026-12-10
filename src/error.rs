//! Errors raised by Two-Factor Authentication flows.

use laravel::errors::Status;

/// Errors of the Two-Factor Authentication flows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Status)]
pub enum TwoFactorError {
    /// The TOTP label can't be built because the issuer is empty.
    #[error("The TOTP issuer cannot be empty.")]
    #[status(500)]
    EmptyIssuer,

    /// The TOTP label can't be built because the user identifier is empty.
    #[error("The TOTP User Identifier cannot be empty.")]
    #[status(500)]
    EmptyIdentifier,

    /// Valid credentials need a Two-Factor code that is missing or wrong.
    ///
    /// Raised by [`TwoFactorLogin`](crate::TwoFactorLogin) and rendered by the provider: JSON
    /// clients get `422` with the error on `input`, browsers get the configured view or a redirect.
    /// Mirrors PHP's `InvalidCodeException` wrapped in an `HttpResponseException`.
    #[error("{message}")]
    #[status(422)]
    CodeRequired {
        /// Request field that holds the code, such as `2fa_code`.
        input: String,
        /// Message shown on the field; empty when the request had no code yet.
        message: String,
        /// View rendered to ask for the code.
        view: String,
        /// Path to redirect to instead of rendering the view, when set.
        redirect: Option<String>,
    },
}
