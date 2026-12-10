//! English messages of the PHP package's `lang/en` files.
//!
//! The responses use these lines; the views hold their own text. Override a view to show other wording.

/// Shown when a route needs a Two-Factor confirmation.
pub const REQUIRED: &str = "Two-Factor Authentication is required.";
/// Shown when a route needs Two-Factor Authentication enabled.
pub const ENABLE: &str = "You need to enable Two-Factor Authentication.";
/// Shown when a code confirms successfully.
pub const SUCCESS: &str = "The 2FA code has been validated successfully.";
/// Shown when a code is wrong, from the PHP `validation.totp_code` line.
pub const TOTP_CODE: &str = "The Code is invalid or has expired.";
