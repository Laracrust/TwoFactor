//! The `TwoFactorAuthentication` model holding each user's shared secret, recovery codes, and
//! safe devices.

use std::fmt;

use laravel::crypt::Encrypted;
use laravel::db::Json;
use laravel::model::model;
use laravel::time::{Timestamp, ToSpan};
use serde::{Deserialize, Serialize};

use crate::config::{RecoveryConfig, TwoFactorConfig};
use crate::totp::{Algorithm, Totp};

/// One-use code that replaces a TOTP code when the user can't reach the authenticator app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCode {
    /// The code the user types.
    pub code: String,
    /// When the code was used; `None` while it is still available.
    pub used_at: Option<Timestamp>,
}

/// A device remembered by cookie, which skips the code until it expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeDevice {
    /// Random token stored in the device cookie.
    #[serde(rename = "2fa_remember")]
    pub token: String,
    /// IP address that added the device.
    pub ip: String,
    /// Unix timestamp when the device was added.
    pub added_at: i64,
}

/// Two-Factor Authentication data of a user, one row per user.
///
/// The row points to its owner through the `authenticatable_type` and `authenticatable_id`
/// columns, like PHP's `morphOne` relation. Users reach it through the
/// [`TwoFactorAuthenticatable`](crate::TwoFactorAuthenticatable) trait, so most applications never
/// query it directly. The shared secret and recovery codes are encrypted at rest and never
/// serialize into JSON.
#[model]
pub struct TwoFactorAuthentication {
    /// Autoincrement key.
    pub id: i64,
    /// Morph name of the owner model, such as `user`.
    pub authenticatable_type: String,
    /// Key of the owner model.
    pub authenticatable_id: i64,
    /// Base32 shared secret, encrypted at rest.
    #[serde(skip)]
    pub shared_secret: Encrypted<String>,
    /// When Two-Factor Authentication was enabled; `None` while pending confirmation.
    pub enabled_at: Option<Timestamp>,
    /// Label shown in authenticator apps, as `{issuer}:{identifier}`.
    pub label: String,
    /// Digits of each code.
    #[default]
    pub digits: u8,
    /// Seconds each code stays current.
    #[default]
    pub seconds: u8,
    /// Previous periods whose codes are still accepted.
    #[default]
    pub window: u8,
    /// HMAC hash function.
    #[default]
    pub algorithm: Algorithm,
    /// Recovery codes, encrypted at rest.
    #[serde(skip)]
    pub recovery_codes: Option<Encrypted<Vec<RecoveryCode>>>,
    /// When the current recovery codes were generated.
    pub recovery_codes_generated_at: Option<Timestamp>,
    /// Devices remembered by cookie.
    #[serde(skip)]
    pub safe_devices: Option<Json<Vec<SafeDevice>>>,
    /// When the row was created.
    pub created_at: Option<Timestamp>,
    /// When the row was last updated.
    pub updated_at: Option<Timestamp>,
}

impl TwoFactorAuthentication {
    /// Returns whether Two-Factor Authentication is enabled.
    pub const fn is_enabled(&self) -> bool {
        self.enabled_at.is_some()
    }

    /// Returns whether Two-Factor Authentication is disabled or pending confirmation.
    pub const fn is_disabled(&self) -> bool {
        !self.is_enabled()
    }

    /// Returns the [`Totp`] generator built from this row's secret and settings.
    pub fn totp(&self) -> Totp {
        Totp::new(
            self.shared_secret.as_str(),
            self.digits,
            self.seconds,
            self.algorithm,
        )
    }

    /// Returns the code of the current period, moved `offset` periods.
    pub fn make_code(&self, offset: i64) -> String {
        self.make_code_at(laravel::now().timestamp(), offset)
    }

    /// Returns the code of the period holding `at`, moved `offset` periods.
    pub fn make_code_at(&self, at: Timestamp, offset: i64) -> String {
        self.totp().code_at(at.as_second(), offset)
    }

    /// Validates `code` against the current period and the configured window.
    ///
    /// A valid code is remembered in the cache until its window passes, so it can't be used twice.
    ///
    /// # Errors
    ///
    /// Fails when the configured cache store doesn't exist or can't be written.
    pub async fn validate_code(&self, code: &str) -> laravel::Result<bool> {
        self.validate_code_at(code, laravel::now().timestamp(), None)
            .await
    }

    /// Validates `code` against the period holding `at` and `window` previous periods, defaulting
    /// to the row's window.
    ///
    /// # Errors
    ///
    /// Fails when the configured cache store doesn't exist or can't be written.
    pub async fn validate_code_at(
        &self,
        code: &str,
        at: Timestamp,
        window: Option<u8>,
    ) -> laravel::Result<bool> {
        let window = window.unwrap_or(self.window);
        let totp = self.totp();

        if !totp.verify(code, at.as_second(), window) {
            return Ok(false);
        }

        // `add` only writes absent keys, so a replayed code fails atomically across workers.
        let expires_at = totp.period_start(at.as_second(), i64::from(window) + 1);
        let ttl = (expires_at - laravel::now().timestamp().as_second()).max(1);

        self.claim_code(code, ttl).await
    }

    /// Remembers `code` as used for `ttl` seconds; returns `false` when it was already remembered.
    pub(crate) async fn claim_code(&self, code: &str, ttl: i64) -> laravel::Result<bool> {
        cache_store()?
            .add(&self.cache_key(code), true, ttl.seconds())
            .await
    }

    /// Returns the cache key remembering `code` as used, as `{prefix}|{id}|{code}`.
    fn cache_key(&self, code: &str) -> String {
        let config = laravel::config();
        let prefix = &config.section::<TwoFactorConfig>().cache.prefix;
        format!("{prefix}|{}|{code}", self.id)
    }

    /// Returns the `otpauth://` URI that authenticator apps import.
    pub fn to_uri(&self) -> String {
        self.totp().to_uri(&self.label)
    }

    /// Renders the `otpauth://` URI as an SVG QR code, sized by the configured `qr_code` section.
    pub fn to_qr(&self) -> String {
        let qr = laravel::config().section::<TwoFactorConfig>().qr_code;
        self.totp().to_qr(&self.label, qr.size, qr.margin)
    }

    /// Returns the shared secret split into groups of four characters.
    pub fn to_grouped_string(&self) -> String {
        self.totp().to_grouped_string()
    }

    /// Returns the recovery codes, or an empty list when there are none.
    pub fn recovery_code_list(&self) -> Vec<RecoveryCode> {
        self.recovery_codes.as_deref().cloned().unwrap_or_default()
    }

    /// Returns whether at least one recovery code is still unused.
    pub fn contains_unused_recovery_codes(&self) -> bool {
        self.recovery_codes
            .as_deref()
            .is_some_and(|codes| codes.iter().any(|code| code.used_at.is_none()))
    }

    /// Returns the recovery codes with `code` marked as used, or `None` when `code` isn't an
    /// unused recovery code.
    pub fn use_recovery_code(&self, code: &str) -> Option<Vec<RecoveryCode>> {
        let mut codes = self.recovery_code_list();
        let found = codes.iter_mut().find(|recovery| {
            recovery.used_at.is_none() && recovery.code.eq_ignore_ascii_case(code)
        })?;

        found.used_at = Some(laravel::now().timestamp());

        Some(codes)
    }

    /// Returns the remembered devices, or an empty list when there are none.
    pub fn safe_device_list(&self) -> Vec<SafeDevice> {
        self.safe_devices
            .as_ref()
            .map(|devices| devices.0.clone())
            .unwrap_or_default()
    }

    /// Returns when the device holding `token` was added, or `None` when it isn't remembered.
    pub fn safe_device_timestamp(&self, token: &str) -> Option<Timestamp> {
        self.safe_devices
            .as_ref()?
            .0
            .iter()
            .find(|device| device.token == token)
            .and_then(|device| Timestamp::from_second(device.added_at).ok())
    }

    /// Generates a batch of unused recovery codes from the `recovery` configuration.
    ///
    /// Uses the configured generator, or uppercase random alphanumeric codes when there is none.
    pub fn generate_recovery_codes(config: &RecoveryConfig) -> Vec<RecoveryCode> {
        (1..=config.codes)
            .map(|iteration| RecoveryCode {
                code: match config.generator {
                    Some(generator) => generator(config.length, iteration, config.codes),
                    None => laravel::str::random(config.length).to_ascii_uppercase(),
                },
                used_at: None,
            })
            .collect()
    }

    /// Generates the random token of a new safe device cookie.
    pub fn generate_safe_device_token() -> String {
        laravel::str::random(100)
    }
}

impl fmt::Display for TwoFactorAuthentication {
    /// Writes the Base32 shared secret, like PHP's `__toString()`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.shared_secret)
    }
}

/// Returns the cache store of used codes: the configured one, or the default store.
fn cache_store() -> laravel::Result<laravel::cache::Repository> {
    match &laravel::config()
        .section::<TwoFactorConfig>()
        .cache
        .store
        .clone()
    {
        Some(store) => laravel::cache::store(store),
        None => laravel::cache::manager().default_store(),
    }
}
