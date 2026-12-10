//! On-premises Two-Factor Authentication (TOTP) for Laravel Rust.
//!
//! Register [`TwoFactorServiceProvider`], implement [`TwoFactorAuthenticatable`] on your user
//! model, and log users in with [`TwoFactorLogin`]. Middleware ([`RequireTwoFactorEnabled`],
//! [`ConfirmTwoFactorCode`], [`ThrottleWithTwoFactor`]), the [`TotpCode`] validation rule, and the
//! [confirmation handlers](http::controllers) cover the rest of the flow.
//!
//! ```no_run
//! use laracrust_two_factor::prelude::*;
//! use laravel::Application;
//!
//! Application::configure().with_providers(|providers| {
//!     providers.add(TwoFactorServiceProvider);
//! });
//! ```

pub mod authenticatable;
pub mod config;
pub mod error;
pub mod events;
pub mod http;
pub mod login;
pub mod messages;
pub mod models;
pub mod provider;
pub mod rules;
pub mod totp;
pub mod two_factor;

pub use authenticatable::TwoFactorAuthenticatable;
pub use config::TwoFactorConfig;
pub use error::TwoFactorError;
pub use http::{ConfirmTwoFactorCode, RequireTwoFactorEnabled, ThrottleWithTwoFactor};
pub use login::TwoFactorLogin;
pub use models::{RecoveryCode, SafeDevice, TwoFactorAuthentication};
pub use provider::TwoFactorServiceProvider;
pub use rules::TotpCode;
pub use totp::{Algorithm, Totp};
pub use two_factor::{TwoFactor, Verification};

/// Common imports for adding Two-Factor Authentication to a Laravel Rust application.
pub mod prelude {
    pub use crate::authenticatable::TwoFactorAuthenticatable;
    pub use crate::config::TwoFactorConfig;
    pub use crate::error::TwoFactorError;
    pub use crate::http::{
        ConfirmTwoFactorCode, RequireTwoFactorEnabled, ThrottleWithTwoFactor, controllers,
    };
    pub use crate::login::TwoFactorLogin;
    pub use crate::models::TwoFactorAuthentication;
    pub use crate::provider::TwoFactorServiceProvider;
    pub use crate::rules::TotpCode;
    pub use crate::two_factor::{TwoFactor, Verification};
}
