# Two-Factor Authentication

- Use `laracrust_two_factor` for TOTP Two-Factor Authentication. Register `TwoFactorServiceProvider` in `with_providers`; it adds the `TwoFactorConfig` section, the `two-factor::` views, and the `two_factor_authentications` migration.
- User models implement `TwoFactorAuthenticatable` (requires `Authenticatable<Id = i64>` and `#[model]`), providing only `two_factor_user_identifier()`. Every other method is an async default: `create_two_factor_auth()`, `confirm_two_factor_auth(code)`, `validate_two_factor_code(Some(code), use_recovery_codes)`, `get_recovery_codes()`, `generate_recovery_codes()`, `disable_two_factor_auth()`.
- Never store, log, or serialize the shared secret or recovery codes yourself. They are `Encrypted` columns on `TwoFactorAuthentication`; show them only through `to_qr()`, `to_uri()`, `to_string()`, and `get_recovery_codes()` right after enabling.
- Always show recovery codes to the user once after `confirm_two_factor_auth()` succeeds, and warn that losing them and the authenticator app locks the account.
- Configuration is code-set in `with_config` through `config.section_mut::<TwoFactorConfig>()`. Only `OTP_TOTP_ISSUER` and `OTP_THROTTLE` come from the environment. Do not change `totp` digits, seconds, or algorithm unless the developer asks, since public authenticator apps may not support other values.
- Middleware is generic over the user model: `RequireTwoFactorEnabled::<User>`, `ConfirmTwoFactorCode::<User>`, `ThrottleWithTwoFactor::<User>`. The `TotpCode` rule receives the user: `TotpCode::new(request.user::<User>().await?)`.
- Activate the `laracrust-two-factor-login` skill when writing login handlers, confirmation routes, or throttling.
