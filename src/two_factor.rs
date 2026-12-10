//! Checks the Two-Factor code of a request after the user's credentials were validated.

use laravel::cookie::Cookie;
use laravel::http::Request;
use serde_json::{Map, Value};

use crate::authenticatable::TwoFactorAuthenticatable;
use crate::config::TwoFactorConfig;

/// Result of checking a user's Two-Factor code, like PHP's `TwoFactor::validate()` plus the
/// `wasTwoFactorBypassedBySafeDevice()` flag.
#[derive(Debug, Clone)]
pub enum Verification {
    /// The user doesn't have Two-Factor Authentication enabled, so no code was needed.
    NotRequired,
    /// The request comes from a remembered safe device, so the code was skipped.
    SafeDevice,
    /// The code was valid. Holds the new safe device cookie when the user asked to remember the
    /// device; attach it to the response with `with_cookie`.
    Code(Option<Cookie>),
    /// The code was missing or wrong.
    Failed,
}

impl Verification {
    /// Returns whether the user may log in.
    pub const fn passed(&self) -> bool {
        !matches!(self, Self::Failed)
    }

    /// Returns whether the code was skipped because the device is safe.
    pub const fn bypassed_by_safe_device(&self) -> bool {
        matches!(self, Self::SafeDevice)
    }

    /// Takes the safe device cookie to attach to the response, if one was created.
    pub fn take_cookie(&mut self) -> Option<Cookie> {
        match self {
            Self::Code(cookie) => cookie.take(),
            _ => None,
        }
    }
}

/// Checks the Two-Factor code a request carries for a user, like PHP's `TwoFactor` class.
///
/// ```ignore
/// use laracrust_two_factor::TwoFactor;
///
/// let verification = TwoFactor::new().validate(&user, &request).await?;
///
/// if verification.passed() {
///     auth.login(&user).await?;
/// }
/// ```
#[derive(Debug, Clone)]
pub struct TwoFactor {
    /// Request field holding the code.
    input: String,
    /// Request field that, when filled, asks to remember the device.
    safe_device_input: String,
}

impl Default for TwoFactor {
    fn default() -> Self {
        Self {
            input: "2fa_code".to_owned(),
            safe_device_input: "safe_device".to_owned(),
        }
    }
}

impl TwoFactor {
    /// Checks the `2fa_code` field, and remembers the device when `safe_device` is filled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads the code from another request field.
    #[must_use]
    pub fn input(mut self, input: impl Into<String>) -> Self {
        self.input = input.into();
        self
    }

    /// Reads the "remember this device" checkbox from another request field.
    #[must_use]
    pub fn safe_device_input(mut self, input: impl Into<String>) -> Self {
        self.safe_device_input = input.into();
        self
    }

    /// Checks `user`'s Two-Factor code in `request`.
    ///
    /// Passes users without Two-Factor Authentication, and safe devices when enabled. A valid code
    /// also remembers the device when the request asks for it and safe devices are enabled.
    ///
    /// # Errors
    ///
    /// Fails when the request body can't be read, or the database or cache fails.
    pub async fn validate<U: TwoFactorAuthenticatable>(
        &self,
        user: &U,
        request: &Request,
    ) -> laravel::Result<Verification> {
        if !user.has_two_factor_enabled().await? {
            return Ok(Verification::NotRequired);
        }

        let safe_devices = laravel::config()
            .section::<TwoFactorConfig>()
            .safe_devices
            .enabled;

        if safe_devices && user.is_safe_device(request).await? {
            return Ok(Verification::SafeDevice);
        }

        let input = input_of(request);

        let Some(code) = code_of(&input, &self.input) else {
            return Ok(Verification::Failed);
        };

        if !user.validate_two_factor_code(Some(&code), true).await? {
            return Ok(Verification::Failed);
        }

        let cookie = if safe_devices && is_filled(input.get(&self.safe_device_input)) {
            Some(user.add_safe_device(request).await?)
        } else {
            None
        };

        Ok(Verification::Code(cookie))
    }
}

/// Returns the request's form or JSON fields, or an empty map when the body has none.
pub(crate) fn input_of(request: &Request) -> Map<String, Value> {
    request.parse().unwrap_or_default()
}

/// Returns the code in `field` when it is a non-empty alphanumeric string or a number, like the
/// PHP `required|alpha_num` check.
pub(crate) fn code_of(input: &Map<String, Value>, field: &str) -> Option<String> {
    let code = match input.get(field)? {
        Value::String(code) => code.clone(),
        Value::Number(code) => code.to_string(),
        _ => return None,
    };

    (!code.is_empty() && code.chars().all(char::is_alphanumeric)).then_some(code)
}

/// Returns whether a field is filled, like PHP's `$request->filled()`: present and not blank.
pub(crate) fn is_filled(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::String(text)) => !text.trim().is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_alphanumeric_codes_only() {
        let input = json!({"a": "123456", "b": 123_456, "c": "12 34", "d": "", "e": true});
        let input = input.as_object().unwrap();

        assert_eq!(code_of(input, "a").as_deref(), Some("123456"));
        assert_eq!(code_of(input, "b").as_deref(), Some("123456"));
        assert_eq!(code_of(input, "c"), None);
        assert_eq!(code_of(input, "d"), None);
        assert_eq!(code_of(input, "e"), None);
        assert_eq!(code_of(input, "missing"), None);
    }

    #[test]
    fn detects_filled_values_like_php() {
        assert!(is_filled(Some(&json!("on"))));
        assert!(is_filled(Some(&json!(false))));
        assert!(!is_filled(Some(&json!("  "))));
        assert!(!is_filled(Some(&json!(null))));
        assert!(!is_filled(None));
    }
}
