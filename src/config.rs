//! Package configuration, the Rust counterpart of the PHP `config/two-factor.php` file.

use laravel::config::Env;
use laravel::http::Request;

use crate::totp::Algorithm;

/// Builds one recovery code from `(length, iteration, amount)`, like PHP's
/// `TwoFactorAuthentication::generateRecoveryCodesUsing()` callback.
pub type RecoveryCodeGenerator = fn(usize, usize, usize) -> String;

/// Returns the rate limiter key of a request for the throttling middleware.
pub type ThrottleKey = fn(&Request) -> String;

/// Returns whether the throttling middleware should count a request.
pub type ShouldThrottle = fn(&Request) -> bool;

/// Cache store that remembers used codes, so a code can't be replayed inside its window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheConfig {
    /// Cache store name; `None` uses the application's default store.
    pub store: Option<String>,
    /// Prefix of the cache keys, written as `{prefix}|{id}|{code}`.
    pub prefix: String,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            store: None,
            prefix: "2fa.code".to_owned(),
        }
    }
}

/// Recovery codes generated when Two-Factor Authentication is enabled.
#[derive(Debug, Clone)]
pub struct RecoveryConfig {
    /// Generates recovery codes on enabling. Disable only when users can recover access otherwise.
    pub enabled: bool,
    /// Number of codes in each batch.
    pub codes: usize,
    /// Characters of each code.
    pub length: usize,
    /// Custom code generator; `None` makes uppercase random alphanumeric codes.
    pub generator: Option<RecoveryCodeGenerator>,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            codes: 10,
            length: 8,
            generator: None,
        }
    }
}

/// Devices remembered by cookie so they skip the code for a while.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeDevicesConfig {
    /// Remembers devices that ask for it when a code is valid.
    pub enabled: bool,
    /// Name of the cookie holding the device token.
    pub cookie: String,
    /// Devices kept per user; newer devices displace the oldest.
    pub max_devices: usize,
    /// Days a device stays safe after it was added.
    pub expiration_days: i64,
}

impl Default for SafeDevicesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cookie: "_2fa_remember".to_owned(),
            max_devices: 3,
            expiration_days: 14,
        }
    }
}

/// Session data of the [`ConfirmTwoFactorCode`](crate::ConfirmTwoFactorCode) middleware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmConfig {
    /// Session key under which the confirmation expiration is stored.
    pub key: String,
    /// Minutes a confirmation is remembered; `None` remembers it for the whole session, like PHP's
    /// `INF`.
    pub time: Option<i64>,
}

impl Default for ConfirmConfig {
    fn default() -> Self {
        Self {
            key: "_2fa".to_owned(),
            time: Some(60 * 3),
        }
    }
}

/// Defaults of the [`TwoFactorLogin`](crate::TwoFactorLogin) helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginConfig {
    /// View rendered to ask for the code.
    pub view: String,
    /// Session key holding the encrypted login credentials between requests.
    pub key: String,
    /// Flashes the credentials for the next request only; `false` keeps them until used, which
    /// helps with Inertia clients that make extra requests before sending the code.
    pub flash: bool,
}

impl Default for LoginConfig {
    fn default() -> Self {
        Self {
            view: "two-factor::login".to_owned(),
            key: "_2fa_login".to_owned(),
            flash: true,
        }
    }
}

/// TOTP settings copied into each new Two-Factor record; changes only affect new activations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpConfig {
    /// Digits of each code.
    pub digits: u8,
    /// Seconds each code stays current.
    pub seconds: u8,
    /// Previous periods whose codes are still accepted.
    pub window: u8,
    /// HMAC hash function.
    pub algorithm: Algorithm,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            digits: 6,
            seconds: 30,
            window: 1,
            algorithm: Algorithm::Sha1,
        }
    }
}

/// Size and margin of the SVG QR code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QrCodeConfig {
    /// Minimum width and height, in pixels.
    pub size: u32,
    /// Quiet zone around the code; zero removes it.
    pub margin: u32,
}

impl Default for QrCodeConfig {
    fn default() -> Self {
        Self {
            size: 400,
            margin: 4,
        }
    }
}

/// Global [`ThrottleWithTwoFactor`](crate::ThrottleWithTwoFactor) middleware settings.
#[derive(Debug, Clone)]
pub struct ThrottleConfig {
    /// Registers the middleware globally. Set by `OTP_THROTTLE=true` or `OTP_THROTTLE=tries,decay`.
    pub enabled: bool,
    /// Requests allowed before asking for a code.
    pub tries: u32,
    /// Seconds the request counter lasts.
    pub decay: i64,
    /// Prefix of the rate limiter key.
    pub prefix: String,
    /// Session key holding when the throttling bypass expires.
    pub session_key: String,
    /// Path the throttled user is redirected to, where the throttle confirmation form lives.
    pub redirect: String,
    /// Minutes the user bypasses throttling after confirming a code.
    pub lifetime: i64,
    /// Builds the rate limiter key of a request; defaults to the client IP.
    pub key: ThrottleKey,
    /// Decides whether a request counts towards the limit; defaults to every request.
    pub should_throttle: ShouldThrottle,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            tries: 6,
            decay: 60,
            prefix: "totp.throttle".to_owned(),
            session_key: "_totp_throttle".to_owned(),
            redirect: "/2fa/throttle".to_owned(),
            lifetime: 10,
            key: |request| request.ip().to_string(),
            should_throttle: |_| true,
        }
    }
}

/// Top-level configuration section for `laracrust-two-factor`.
///
/// [`TwoFactorServiceProvider`](crate::TwoFactorServiceProvider) registers it from environment
/// variables; override any field inside `with_config`:
///
/// ```no_run
/// use laracrust_two_factor::{TwoFactorConfig, TwoFactorServiceProvider};
/// use laravel::Application;
///
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(TwoFactorServiceProvider);
///     })
///     .with_config(|config, _| {
///         config.section_mut::<TwoFactorConfig>().safe_devices.enabled = true;
///     });
/// ```
#[derive(Debug, Clone)]
pub struct TwoFactorConfig {
    /// Cache store of used codes.
    pub cache: CacheConfig,
    /// Recovery codes.
    pub recovery: RecoveryConfig,
    /// Safe devices.
    pub safe_devices: SafeDevicesConfig,
    /// Confirmation middleware.
    pub confirm: ConfirmConfig,
    /// Login helper.
    pub login: LoginConfig,
    /// Bytes of each new shared secret; RFC 4226 recommends 20 (160 bits).
    pub secret_length: usize,
    /// Issuer shown in authenticator apps; `None` uses the application name.
    pub issuer: Option<String>,
    /// TOTP settings of new records.
    pub totp: TotpConfig,
    /// QR code rendering.
    pub qr_code: QrCodeConfig,
    /// Global throttling middleware.
    pub throttle: ThrottleConfig,
}

impl Default for TwoFactorConfig {
    fn default() -> Self {
        Self {
            cache: CacheConfig::default(),
            recovery: RecoveryConfig::default(),
            safe_devices: SafeDevicesConfig::default(),
            confirm: ConfirmConfig::default(),
            login: LoginConfig::default(),
            secret_length: 20,
            issuer: None,
            totp: TotpConfig::default(),
            qr_code: QrCodeConfig::default(),
            throttle: ThrottleConfig::default(),
        }
    }
}

impl TwoFactorConfig {
    /// Builds the configuration from `OTP_TOTP_ISSUER` and `OTP_THROTTLE`, defaulting the rest.
    ///
    /// `OTP_THROTTLE` takes `true`/`false`, or `tries,decay` (such as `3,15`) to enable throttling
    /// with that threshold.
    pub fn from_env(env: &Env) -> Self {
        let mut config = Self::default();

        if let Some(issuer) = env.get::<String>("OTP_TOTP_ISSUER")
            && !issuer.trim().is_empty()
        {
            config.issuer = Some(issuer);
        }

        if let Some(throttle) = env.get::<String>("OTP_THROTTLE") {
            config.throttle.apply_env(&throttle);
        }

        config
    }
}

impl ThrottleConfig {
    /// Applies an `OTP_THROTTLE` value: a boolean, or `tries,decay` that also enables throttling.
    fn apply_env(&mut self, value: &str) {
        match value.trim().split_once(',') {
            Some((tries, decay)) => {
                self.enabled = true;
                self.tries = tries.trim().parse().unwrap_or(self.tries);
                self.decay = decay.trim().parse().unwrap_or(self.decay);
            }
            None => self.enabled = matches!(value.trim(), "true" | "1" | "on" | "yes"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_throttle_env_values() {
        let mut throttle = ThrottleConfig::default();
        throttle.apply_env("3,15");
        assert!(throttle.enabled);
        assert_eq!((throttle.tries, throttle.decay), (3, 15));

        let mut throttle = ThrottleConfig::default();
        throttle.apply_env("true");
        assert!(throttle.enabled);
        assert_eq!((throttle.tries, throttle.decay), (6, 60));

        throttle.apply_env("false");
        assert!(!throttle.enabled);
    }
}
