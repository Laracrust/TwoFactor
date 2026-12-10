//! The [`TotpCode`] validation rule, which checks a code against a user.

use laravel::validation::{Field, InputValue, RuleError, ValidationRule};

use crate::authenticatable::TwoFactorAuthenticatable;
use crate::messages::TOTP_CODE;

/// Requires the field to hold a valid Two-Factor code of the given user, like PHP's `totp` rule.
///
/// Fails for `None` (a guest) and for users without Two-Factor Authentication enabled. Accepts
/// recovery codes unless built with [`TotpCode::code_only`], the PHP `totp:code` rule. The rule is
/// non-implicit, so pair it with `required`.
///
/// A rule cannot reach the request, so add it from the input's `ValidatesRequest::rules`, which
/// can:
///
/// ```ignore
/// use laracrust_two_factor::TotpCode;
/// use laravel::validation::{Rule, Rules, ValidatesRequest};
///
/// #[laravel::input]
/// pub struct CheckCode {
///     #[validate(required)]
///     code: String,
/// }
///
/// impl ValidatesRequest for CheckCode {
///     async fn authorize(request: &Request) -> laravel::Result<bool> {
///         request.authenticated().await
///     }
///
///     async fn rules(&self, request: &Request, rules: Rules) -> laravel::Result<Rules> {
///         let user = request.user::<User>().await?;
///
///         Ok(rules.field("code", [Rule::custom(TotpCode::new(user))]))
///     }
/// }
/// ```
pub struct TotpCode<U> {
    /// The user whose code the field must hold, or `None` for a guest.
    user: Option<U>,
    /// Whether an unused recovery code also passes.
    use_recovery_codes: bool,
}

impl<U> TotpCode<U> {
    /// Accepts the user's TOTP codes and unused recovery codes.
    pub const fn new(user: Option<U>) -> Self {
        Self {
            user,
            use_recovery_codes: true,
        }
    }

    /// Accepts the user's TOTP codes only.
    pub const fn code_only(user: Option<U>) -> Self {
        Self {
            user,
            use_recovery_codes: false,
        }
    }
}

impl<U: TwoFactorAuthenticatable> ValidationRule for TotpCode<U> {
    /// Rejects the field unless the user accepts it as a code.
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let Some(code) = field.value.and_then(InputValue::as_str) else {
            return Err(field.reject(TOTP_CODE));
        };

        match &self.user {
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
