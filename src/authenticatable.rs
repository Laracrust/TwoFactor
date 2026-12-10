//! The [`TwoFactorAuthenticatable`] trait, which gives a user model Two-Factor Authentication.

use std::future::Future;

use laravel::auth::Authenticatable;
use laravel::cookie::Cookie;
use laravel::db::Json;
use laravel::http::Request;
use laravel::model::{Model, create, update};
use laravel::time::ToSpan;

use crate::config::TwoFactorConfig;
use crate::error::TwoFactorError;
use crate::events::{
    TwoFactorDisabled, TwoFactorEnabled, TwoFactorRecoveryCodesDepleted,
    TwoFactorRecoveryCodesGenerated,
};
use crate::models::{RecoveryCode, SafeDevice, TwoFactorAuthentication};
use crate::totp::Totp;

/// Gives a user model Two-Factor Authentication, like PHP's `TwoFactorAuthenticatable` contract
/// and `TwoFactorAuthentication` trait together.
///
/// Implement it on a model that derives `Authenticatable` with an `i64` key, providing only the
/// identifier shown in authenticator apps; every other method has a default:
///
/// ```ignore
/// use laracrust_two_factor::TwoFactorAuthenticatable;
///
/// impl TwoFactorAuthenticatable for User {
///     fn two_factor_user_identifier(&self) -> String {
///         self.email.clone()
///     }
/// }
/// ```
///
/// The user's data lives in one [`TwoFactorAuthentication`] row, found by the model's morph name
/// and key, so each method reads the row fresh instead of caching it on the user.
pub trait TwoFactorAuthenticatable: Authenticatable<Id = i64> + Model {
    /// Returns the account name shown in authenticator apps, such as the user's email.
    fn two_factor_user_identifier(&self) -> String;

    /// Returns the issuer shown in authenticator apps: the configured issuer, or the app name.
    fn two_factor_issuer(&self) -> String {
        let config = laravel::config();
        config
            .section::<TwoFactorConfig>()
            .issuer
            .clone()
            .unwrap_or_else(|| config.app.name.clone())
    }

    /// Returns the user's Two-Factor row, or `None` before it was ever created.
    fn two_factor_auth(
        &self,
    ) -> impl Future<Output = laravel::Result<Option<TwoFactorAuthentication>>> + Send {
        find(self)
    }

    /// Returns whether the user has Two-Factor Authentication enabled.
    fn has_two_factor_enabled(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        async move { Ok(find(self).await?.is_some_and(|auth| auth.is_enabled())) }
    }

    /// Creates a fresh shared secret for the user to scan, disabling any previous one.
    ///
    /// The returned row renders as a QR code (`to_qr`), URI (`to_uri`), or string. The secret
    /// stays disabled until [`Self::confirm_two_factor_auth`] receives a valid code.
    fn create_two_factor_auth(
        &self,
    ) -> impl Future<Output = laravel::Result<TwoFactorAuthentication>> + Send {
        create_auth(self)
    }

    /// Enables Two-Factor Authentication when `code` is valid for the pending secret.
    ///
    /// Returns `true` right away when it was already enabled.
    fn confirm_two_factor_auth(
        &self,
        code: &str,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        confirm(self, code)
    }

    /// Enables Two-Factor Authentication, generating recovery codes when they are enabled.
    fn enable_two_factor_auth(&self) -> impl Future<Output = laravel::Result<()>> + Send {
        async move {
            match find(self).await? {
                Some(auth) => enable(self, auth).await,
                None => Ok(()),
            }
        }
    }

    /// Disables Two-Factor Authentication, deleting the secret, recovery codes, and safe devices.
    fn disable_two_factor_auth(&self) -> impl Future<Output = laravel::Result<()>> + Send {
        async move {
            if let Some(auth) = find(self).await? {
                auth.delete().await?;
            }

            TwoFactorDisabled { user: self.clone() }.dispatch().await
        }
    }

    /// Returns whether `code` is a valid TOTP code, or an unused recovery code when
    /// `use_recovery_codes` is `true`. A recovery code is marked used when it matches.
    ///
    /// Always `false` when the code is missing or Two-Factor Authentication is disabled.
    fn validate_two_factor_code(
        &self,
        code: Option<&str>,
        use_recovery_codes: bool,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        validate_code(self, code, use_recovery_codes)
    }

    /// Returns the code of the current period moved `offset` periods, or `None` without a secret.
    ///
    /// Useful in tests to issue the code an authenticator app would show.
    fn make_two_factor_code(
        &self,
        offset: i64,
    ) -> impl Future<Output = laravel::Result<Option<String>>> + Send {
        async move { Ok(find(self).await?.map(|auth| auth.make_code(offset))) }
    }

    /// Returns the user's recovery codes, or an empty list when there are none.
    fn get_recovery_codes(
        &self,
    ) -> impl Future<Output = laravel::Result<Vec<RecoveryCode>>> + Send {
        async move {
            Ok(find(self)
                .await?
                .map(|auth| auth.recovery_code_list())
                .unwrap_or_default())
        }
    }

    /// Replaces the recovery codes with a new batch and returns it.
    fn generate_recovery_codes(
        &self,
    ) -> impl Future<Output = laravel::Result<Vec<RecoveryCode>>> + Send {
        async move {
            let mut auth = find_or_fail(self).await?;
            regenerate_recovery_codes(self, &mut auth).await?;
            Ok(auth.recovery_code_list())
        }
    }

    /// Returns the user's remembered devices.
    fn safe_devices(&self) -> impl Future<Output = laravel::Result<Vec<SafeDevice>>> + Send {
        async move {
            Ok(find(self)
                .await?
                .map(|auth| auth.safe_device_list())
                .unwrap_or_default())
        }
    }

    /// Remembers the device of `request`, returning the cookie the response must attach.
    ///
    /// Laravel Rust has no cookie queue, so attach it with `response.with_cookie(cookie)`. The
    /// newest devices are kept up to the configured maximum.
    fn add_safe_device(
        &self,
        request: &Request,
    ) -> impl Future<Output = laravel::Result<Cookie>> + Send {
        let ip = request.ip().to_string();
        async move { add_safe_device(self, ip).await }
    }

    /// Forgets every remembered device.
    fn flush_safe_devices(&self) -> impl Future<Output = laravel::Result<()>> + Send {
        async move {
            if let Some(mut auth) = find(self).await? {
                update!(auth { safe_devices: None }).await?;
            }
            Ok(())
        }
    }

    /// Returns whether the request comes from a remembered device that hasn't expired.
    fn is_safe_device(
        &self,
        request: &Request,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let config = laravel::config();
        let token = request.cookie(&config.section::<TwoFactorConfig>().safe_devices.cookie);
        async move { is_safe_device(self, token).await }
    }

    /// Returns whether the request doesn't come from a remembered device.
    fn is_not_safe_device(
        &self,
        request: &Request,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let safe = self.is_safe_device(request);
        async move { Ok(!safe.await?) }
    }
}

/// Finds the Two-Factor row of `user` by its morph name and key.
async fn find<U: TwoFactorAuthenticatable>(
    user: &U,
) -> laravel::Result<Option<TwoFactorAuthentication>> {
    TwoFactorAuthentication::first_where(
        TwoFactorAuthentication::authenticatable_type.eq(U::META.morph)
            & TwoFactorAuthentication::authenticatable_id.eq(user.auth_id()),
    )
    .await
}

/// Finds the Two-Factor row of `user`, failing when it doesn't exist yet.
async fn find_or_fail<U: TwoFactorAuthenticatable>(
    user: &U,
) -> laravel::Result<TwoFactorAuthentication> {
    find(user)
        .await?
        .ok_or_else(|| laravel::Error::msg("The user has no Two-Factor Authentication data."))
}

/// Builds the `{issuer}:{identifier}` label, failing when either part is empty.
fn label<U: TwoFactorAuthenticatable>(user: &U) -> laravel::Result<String> {
    // Authenticator apps split the label at the first colon.
    let issuer = user.two_factor_issuer().replace(':', "");
    if issuer.is_empty() {
        return Err(TwoFactorError::EmptyIssuer.into());
    }

    let identifier = user.two_factor_user_identifier();
    if identifier.is_empty() {
        return Err(TwoFactorError::EmptyIdentifier.into());
    }

    Ok(format!("{issuer}:{identifier}"))
}

/// Writes a new secret, label, and TOTP settings, clearing every other column, like PHP's
/// `flushAuth()` followed by `save()`.
async fn create_auth<U: TwoFactorAuthenticatable>(
    user: &U,
) -> laravel::Result<TwoFactorAuthentication> {
    let label = label(user)?;
    let config = laravel::config();
    let config = config.section::<TwoFactorConfig>();
    let secret = Totp::generate_secret(config.secret_length);
    let totp = config.totp;

    match find(user).await? {
        Some(mut auth) => {
            update!(auth {
                shared_secret: secret,
                label,
                enabled_at: None,
                digits: totp.digits,
                seconds: totp.seconds,
                window: totp.window,
                algorithm: totp.algorithm,
                recovery_codes: None,
                recovery_codes_generated_at: None,
                safe_devices: None,
            })
            .await?;
            Ok(auth)
        }
        None => {
            create!(TwoFactorAuthentication {
                authenticatable_type: U::META.morph,
                authenticatable_id: user.auth_id(),
                shared_secret: secret,
                label,
                digits: totp.digits,
                seconds: totp.seconds,
                window: totp.window,
                algorithm: totp.algorithm,
            })
            .await
        }
    }
}

/// Enables a pending secret when `code` is valid.
async fn confirm<U: TwoFactorAuthenticatable>(user: &U, code: &str) -> laravel::Result<bool> {
    let Some(auth) = find(user).await? else {
        return Ok(false);
    };

    if auth.is_enabled() {
        return Ok(true);
    }

    if !auth.validate_code(code).await? {
        return Ok(false);
    }

    enable(user, auth).await?;

    Ok(true)
}

/// Marks the row enabled, generates recovery codes when enabled, and dispatches the event.
async fn enable<U: TwoFactorAuthenticatable>(
    user: &U,
    mut auth: TwoFactorAuthentication,
) -> laravel::Result<()> {
    update!(auth {
        enabled_at: laravel::now()
    })
    .await?;

    let recovery_enabled = laravel::config()
        .section::<TwoFactorConfig>()
        .recovery
        .enabled;

    if recovery_enabled {
        regenerate_recovery_codes(user, &mut auth).await?;
    }

    TwoFactorEnabled { user: user.clone() }.dispatch().await
}

/// Writes a new batch of recovery codes into `auth` and dispatches the event.
async fn regenerate_recovery_codes<U: TwoFactorAuthenticatable>(
    user: &U,
    auth: &mut TwoFactorAuthentication,
) -> laravel::Result<()> {
    let codes = TwoFactorAuthentication::generate_recovery_codes(
        &laravel::config().section::<TwoFactorConfig>().recovery,
    );

    update!(auth {
        recovery_codes: codes,
        recovery_codes_generated_at: laravel::now(),
    })
    .await?;

    TwoFactorRecoveryCodesGenerated { user: user.clone() }
        .dispatch()
        .await
}

/// Checks a TOTP code, then an unused recovery code when allowed.
async fn validate_code<U: TwoFactorAuthenticatable>(
    user: &U,
    code: Option<&str>,
    use_recovery_codes: bool,
) -> laravel::Result<bool> {
    let Some(code) = code else {
        return Ok(false);
    };

    let Some(mut auth) = find(user)
        .await?
        .filter(TwoFactorAuthentication::is_enabled)
    else {
        return Ok(false);
    };

    if auth.validate_code(code).await? {
        return Ok(true);
    }

    if !use_recovery_codes {
        return Ok(false);
    }

    let Some(codes) = auth.use_recovery_code(code) else {
        return Ok(false);
    };

    // `add` only writes absent keys, so the same recovery code can't pass twice in parallel.
    if !auth.claim_code(&code.to_ascii_uppercase(), 60).await? {
        return Ok(false);
    }

    update!(auth {
        recovery_codes: codes
    })
    .await?;

    if !auth.contains_unused_recovery_codes() {
        TwoFactorRecoveryCodesDepleted { user: user.clone() }
            .dispatch()
            .await?;
    }

    Ok(true)
}

/// Adds a device for the IP `ip` and returns its cookie.
async fn add_safe_device<U: TwoFactorAuthenticatable>(
    user: &U,
    ip: String,
) -> laravel::Result<Cookie> {
    let mut auth = find_or_fail(user).await?;
    let safe = laravel::config()
        .section::<TwoFactorConfig>()
        .safe_devices
        .clone();
    let token = TwoFactorAuthentication::generate_safe_device_token();

    let mut devices = auth.safe_device_list();
    devices.push(SafeDevice {
        token: token.clone(),
        ip,
        added_at: laravel::now().timestamp().as_second(),
    });
    // Newest first, so truncating drops the oldest devices.
    devices.sort_by_key(|device| std::cmp::Reverse(device.added_at));
    devices.truncate(safe.max_devices);

    update!(auth {
        safe_devices: Json(devices)
    })
    .await?;

    Ok(Cookie::new(safe.cookie, token).max_age(safe.expiration_days.days()))
}

/// Returns whether `token` belongs to a device added less than the expiration days ago.
async fn is_safe_device<U: TwoFactorAuthenticatable>(
    user: &U,
    token: Option<String>,
) -> laravel::Result<bool> {
    let (Some(token), Some(auth)) = (token, find(user).await?) else {
        return Ok(false);
    };

    let days = laravel::config()
        .section::<TwoFactorConfig>()
        .safe_devices
        .expiration_days;

    Ok(auth.safe_device_timestamp(&token).is_some_and(|added| {
        added.as_second() + days * 86_400 > laravel::now().timestamp().as_second()
    }))
}
