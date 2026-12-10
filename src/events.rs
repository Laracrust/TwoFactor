//! Events dispatched when a user's Two-Factor Authentication changes.
//!
//! Each event carries the user, so listeners name the user type they handle:
//!
//! ```ignore
//! use laracrust_two_factor::events::TwoFactorRecoveryCodesDepleted;
//! use laravel::event::{Event, listener};
//!
//! #[listener]
//! async fn mail_new_codes(event: Event<TwoFactorRecoveryCodesDepleted<User>>) {
//!     // Tell `event.user` to generate new recovery codes...
//! }
//! ```

use laravel::event::Event;

/// A user enabled Two-Factor Authentication.
#[derive(Clone, Event)]
pub struct TwoFactorEnabled<U>
where
    U: Send + Sync + 'static,
{
    /// The user that enabled it.
    pub user: U,
}

/// A user disabled Two-Factor Authentication.
#[derive(Clone, Event)]
pub struct TwoFactorDisabled<U>
where
    U: Send + Sync + 'static,
{
    /// The user that disabled it.
    pub user: U,
}

/// A user generated a new batch of recovery codes, invalidating the previous one.
#[derive(Clone, Event)]
pub struct TwoFactorRecoveryCodesGenerated<U>
where
    U: Send + Sync + 'static,
{
    /// The user that generated them.
    pub user: U,
}

/// A user used their last recovery code.
///
/// Listen to it to remind the user to generate new codes before they are locked out.
#[derive(Clone, Event)]
pub struct TwoFactorRecoveryCodesDepleted<U>
where
    U: Send + Sync + 'static,
{
    /// The user that depleted them.
    pub user: U,
}
