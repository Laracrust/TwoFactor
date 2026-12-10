//! The [`TotpCode`] validation rule, which checks a code against the authenticated user.

use std::marker::PhantomData;

use laravel::validation::{Field, InputValue, RuleError, ValidationRule};

use crate::authenticatable::TwoFactorAuthenticatable;
use crate::messages::TOTP_CODE;

/// Requires the field to hold a valid Two-Factor code of the authenticated user, like PHP's
/// `totp` rule.
///
/// Fails for guests and users without Two-Factor Authentication enabled. Accepts recovery codes
/// unless built with [`TotpCode::code_only`], the PHP `totp:code` rule. The rule is non-implicit, so
/// pair it with `required`, and validate with `request.validate()` or `Valid<T>` so the rule can
/// reach the request.
///
/// ```ignore
/// use laracrust_two_factor::TotpCode;
///
/// #[laravel::input]
/// #[validate(authenticated)]
/// pub struct CheckCode {
///     #[validate(required, TotpCode::<User>::new())]
///     code: String,
/// }
/// ```
pub struct TotpCode<U> {
    /// Whether an unused recovery code also passes.
    use_recovery_codes: bool,
    /// The user type the rule resolves.
    user: PhantomData<fn() -> U>,
}

impl<U> TotpCode<U> {
    /// Accepts TOTP codes and unused recovery codes.
    pub const fn new() -> Self {
        Self {
            use_recovery_codes: true,
            user: PhantomData,
        }
    }

    /// Accepts TOTP codes only.
    pub const fn code_only() -> Self {
        Self {
            use_recovery_codes: false,
            user: PhantomData,
        }
    }
}

impl<U> Default for TotpCode<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: TwoFactorAuthenticatable> ValidationRule for TotpCode<U> {
    /// Rejects the field unless the authenticated user accepts it as a code.
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let Some(code) = field.value.and_then(InputValue::as_str) else {
            return Err(field.reject(TOTP_CODE));
        };

        // shortcut: `Field::request` is doc-hidden in laravel-rust 0.2 (it is how the built-in
        // `current_password` rule reaches the user); switch when a public accessor lands.
        let user = field.request("TotpCode")?.user::<U>().await?;

        match user {
            Some(user)
                if user
                    .validate_two_factor_code(Some(code), self.use_recovery_codes)
                    .await? =>
            {
                Ok(())
            }
            _ => Err(field.reject(TOTP_CODE)),
        }
    }
}
