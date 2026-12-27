# Two Factor

[![Latest Version on crates.io](https://img.shields.io/crates/v/laracrust-two-factor.svg)](https://crates.io/crates/laracrust-two-factor)
[![Documentation](https://docs.rs/laracrust-two-factor/badge.svg)](https://docs.rs/laracrust-two-factor)
[![Latest stable test run](https://github.com/Laracrust/TwoFactor/workflows/Tests/badge.svg)](https://github.com/Laracrust/TwoFactor/actions)
[![Codecov coverage](https://codecov.io/gh/Laracrust/TwoFactor/graph/badge.svg)](https://codecov.io/gh/Laracrust/TwoFactor)

On-premises Two-Factor Authentication for Laravel Rust, out of the box.

```rust
use laracrust_two_factor::TwoFactorAuthenticatable;

if user.validate_two_factor_code(Some(&code), true).await? {
    println!("Welcome back!");
}
```

## Keep this package free

[![](.github/assets/support.png)](https://github.com/sponsors/DarkGhostHunter)

Your support allows me to keep this package free, up-to-date and maintainable. Alternatively, you can **spread the word on social media**.

## Requirements

* Rust 1.99 or later (edition 2024)
* Laravel Rust 0.7 (`laravel-rust`)

## Installation

Fire up Cargo and require it into your project:

```bash
cargo add laracrust-two-factor
```

### Cargo features

The package stores its data in a table, and Laravel Rust needs a database driver to compile its `database` feature. Enable the same driver your application uses:

| Feature | Default | Enables |
|---|---|---|
| `sqlite` | Yes | `laravel-rust/database-sqlite` |
| `postgres` | No | `laravel-rust/database-postgres` |
| `mysql` | No | `laravel-rust/database-mysql` (MySQL and MariaDB) |

```bash
cargo add laracrust-two-factor --no-default-features --features postgres
```

### How this works

This package adds a trait to detect if a user, after the credentials are deemed valid, should use Two-Factor Authentication as a second layer of authentication.

It includes custom views and a helper to handle the Two-Factor authentication itself during login attempts.

Works without middleware or new guards, but you can go full manual if you want.

> [!NOTE]
>
> Since 0.6, Laravel Rust has its own [two-factor authentication](https://github.com/laravel/rust-framework/blob/0.x/docs/two-factor-authentication.md), with types also named `TwoFactor` and `TwoFactorAuthenticatable`. Pick one of the two for your user model. Laravel keeps the credentials in a `two_factor` field of the user, so don't add that field when you use this package, which keeps them in its own table.

## Set up

1. Register `TwoFactorServiceProvider` when configuring your application. It registers the configuration, the views, and the migration of the `two_factor_authentications` table.

```rust
use laracrust_two_factor::TwoFactorServiceProvider;
use laravel::Application;

Application::configure().with_providers(|providers| {
    providers.add(TwoFactorServiceProvider);
});
```

Then migrate your database like always:

```bash
laravel migrate
```

2. Implement `TwoFactorAuthenticatable` on your `User` model, or any other model deriving `Authenticatable` with an `i64` key. Only the account name shown in the authenticator app is required:

```rust
use laracrust_two_factor::TwoFactorAuthenticatable;

impl TwoFactorAuthenticatable for User {
    fn two_factor_user_identifier(&self) -> String {
        self.email.clone()
    }
}
```

That's it. You're now ready to use 2FA in your application.

### Enabling Two-Factor Authentication

To enable Two-Factor Authentication for the User, they must sync the Shared Secret between their Authenticator app and the application.

> [!TIP]
>
> Free Authenticator Apps, in no particular order, are [iOS Authenticator](https://www.apple.com/ios/), [FreeOTP](https://freeotp.github.io/), [Authy](https://authy.com/), [2FAS](https://2fas.com/), [2Stable Authenticator](https://authenticator.2stable.com/), [Step-two](https://steptwo.app/), [BinaryRoot Authenticator](https://www.binaryboot.com/totp-authenticator) and [Google](https://apps.apple.com/app/google-authenticator/id388497605) [Authenticator](https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2&hl=en).

To start, generate the necessary data using `create_two_factor_auth()`. This returns the `TwoFactorAuthentication` record holding the _Shared Secret_, which you can show to the User as a string or QR Code (encoded as SVG) in your view.

```rust
use laravel::auth::Authenticated;
use laravel::view::{View, data, view};

pub async fn prepare_two_factor(Authenticated(user): Authenticated<User>) -> laravel::Result<View> {
    let secret = user.create_two_factor_auth().await?;

    Ok(view("user.2fa", data! {
        qr_code => secret.to_qr(),        // As QR Code
        uri => secret.to_uri(),           // As "otpauth://" URI.
        string => secret.to_string(),     // As a string
    }))
}
```

> [!TIP]
>
> When you use `create_two_factor_auth()` on someone with Two-Factor Authentication already enabled, the previous data becomes permanently invalid. This ensures a User **never** has two Shared Secrets enabled at any given time.

Then, the User must confirm the Shared Secret with a Code generated by their Authenticator app. The `confirm_two_factor_auth()` method will automatically enable it if the code is valid.

```rust
#[laravel::input]
#[validate(authenticated)]
pub struct ConfirmTwoFactor {
    #[validate(required)]
    code: String,
}

pub async fn confirm_two_factor(
    Authenticated(user): Authenticated<User>,
    Valid(form): Valid<ConfirmTwoFactor>,
) -> laravel::Result<String> {
    let activated = user.confirm_two_factor_auth(&form.code).await?;

    // ...
}
```

If the User doesn't issue the correct Code, the method will return `false`. You can tell the User to double-check its device's timezone, or create another Shared Secret with `create_two_factor_auth()`.

### Recovery Codes

Recovery Codes are automatically generated each time the Two-Factor Authentication is enabled. By default, a list of ten one-use 8-characters codes are created.

You can show them using `get_recovery_codes()`.

```rust
pub async fn confirm_two_factor(
    Authenticated(user): Authenticated<User>,
    Valid(form): Valid<ConfirmTwoFactor>,
) -> laravel::Result<Json<Vec<RecoveryCode>>> {
    if !user.confirm_two_factor_auth(&form.code).await? {
        invalid!(code => "Try again!");
    }

    Ok(Json(user.get_recovery_codes().await?))
}
```

You're free on how to show these codes to the User, but **ensure** you show them at least one time after a successfully enabling Two-Factor Authentication, and ask them to print them somewhere.

> [!TIP]
>
> These Recovery Codes are handled automatically when the User sends it instead of a TOTP code. If it's a recovery code, the package will use and mark it as invalid, so it can't be used again.

The User can generate a fresh batch of codes using `generate_recovery_codes()`, which replaces the previous batch.

```rust
pub async fn show_recovery_codes(
    Authenticated(user): Authenticated<User>,
) -> laravel::Result<Json<Vec<RecoveryCode>>> {
    Ok(Json(user.generate_recovery_codes().await?))
}
```

> [!IMPORTANT]
>
> If the User depletes their recovery codes without disabling Two-Factor Authentication, or Recovery Codes are deactivated, **they may be locked out forever without their Authenticator app**. Ensure you have countermeasures in these cases, like recovery emails.

#### Custom Recovery Codes

While it's not recommended, as the included logic will suffice for the vast majority of situations, you can create your own generator for recovery codes. Set a function in `recovery.generator` of the configuration. It receives the code length, the iteration (starting at 1), and the amount of codes, and should return a random alphanumeric code.

```rust
use laracrust_two_factor::TwoFactorConfig;

Application::configure().with_config(|config, _| {
    config.section_mut::<TwoFactorConfig>().recovery.generator = Some(|length, _iteration, _amount| {
        my_random_generator(length)
    });
});
```

### Logging in

The easiest way to log in users in your application is to use the `TwoFactorLogin` helper. It comes with everything you would need to handle a user that requires a 2FA Code:

- Only works if the user has 2FA enabled.
- Shows a custom form if the 2FA code is required.
- Credentials are encrypted and flashed in the session to re-use them.

In your login handler, call `attempt()` with the credentials. If the user requires a 2FA Code, the attempt fails with `TwoFactorError::CodeRequired`, which the package renders as the code form.

You can **blatantly copy-and-paste this code** in your login handler:

```rust
use laracrust_two_factor::TwoFactorLogin;
use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::validation::invalid;

#[laravel::input]
pub struct Login {
    // Empty when the user only sends the 2FA code: the helper reuses the stored credentials.
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    remember: bool,
}

pub async fn login(auth: Auth<User>, request: Request) -> laravel::Result<Response> {
    let form: Login = request.parse()?;
    let password = Password::from(form.password);

    let Some(mut login) = TwoFactorLogin::new(&auth, &request)
        .attempt(&form.email, &password, form.remember)
        .await?
    else {
        invalid!(email => "There is no existing user for these credentials");
    };

    let redirect = Redirect::intended(dashboard::show, ()).into_response();

    // A new safe device cookie must travel with the response.
    Ok(match login.take_cookie() {
        Some(cookie) => redirect.with_cookie(cookie),
        None => redirect,
    })
}
```

Rate-limit the login route too, because a wrong code costs the attacker nothing otherwise:

```rust
use laravel::http::middleware::Throttle;

route.post("/login", login).middleware(Throttle::per_minute(5));
```

You can further customize how to handle the 2FA code authentication procedure with the following fluent methods:

| Method                | Description                                                                 |
|-----------------------|-----------------------------------------------------------------------------|
| `view(view)`          | Return a custom view to handle the 2FA Code retry.                          |
| `redirect(path)`      | Redirect to a location to handle the 2FA Code retry.                        |
| `message(message)`    | Return a custom message when the 2FA code fails or is not present.          |
| `input(input)`        | Sets the input where the TOTP code is in the request. Defaults to `2fa_code`. |
| `session_key(key)`    | The key used to flash the encrypted credentials. Defaults to `_2fa_login`.  |

For example, we can change the message to show and the input to use from the login form.

```rust
TwoFactorLogin::new(&auth, &request)
    .message("You need 2FA set up to access this area")
    .redirect("/auth/2fa-required")
    .input("2fa-code")
    .attempt(&form.email, &password, form.remember)
    .await?;
```

JSON clients receive `422 Unprocessable Content` with the error on the code input, instead of the view.

Alternatively, you may validate the credentials yourself with `Auth::validate()` and check the code with `TwoFactor`, which tells if the user may log in:

```rust
use laracrust_two_factor::TwoFactor;

let Some(user) = auth.validate(&form.email, &form.password).await? else {
    invalid!(email => "These credentials do not match our records.");
};

if TwoFactor::new().validate(&user, &request).await?.passed() {
    auth.login(&user).await?;
}
```

#### Determining Safe Device bypass

When the user is under a [safe device](#safe-devices), which is determined by cookie, no 2FA code will be required to log in. To check if this was the case, use `bypassed_by_safe_device()` on the `Verification` that `attempt()` returns.

```rust
if login.bypassed_by_safe_device() {
    // Do something ...
}
```

### Deactivation

You can deactivate Two-Factor Authentication for a given User using the `disable_two_factor_auth()` method. This will automatically invalidate the authentication data, allowing the User to log in with just their credentials.

```rust
pub async fn disable_two_factor_auth(Authenticated(user): Authenticated<User>) -> laravel::Result<&'static str> {
    user.disable_two_factor_auth().await?;

    Ok("Two-Factor Authentication has been disabled!")
}
```

## Events

The following events are dispatched in addition to the default Authentication events. Each one carries the `user`, so listeners name the user type they handle, like `Event<TwoFactorEnabled<User>>`.

* `TwoFactorEnabled`: A User has enabled Two-Factor Authentication.
* `TwoFactorRecoveryCodesDepleted`: A User has used their last Recovery Code.
* `TwoFactorRecoveryCodesGenerated`: A User has generated a new set of Recovery Codes.
* `TwoFactorDisabled`: A User has disabled Two-Factor Authentication.

```rust
use laracrust_two_factor::events::TwoFactorRecoveryCodesDepleted;
use laravel::event::{Event, listener};

#[listener]
async fn mail_new_codes(event: Event<TwoFactorRecoveryCodesDepleted<User>>) {
    // ...
}
```

> [!TIP]
>
> You can use `TwoFactorRecoveryCodesDepleted` to tell the User to create more Recovery Codes or mail them some more.

## Middleware

TwoFactor comes with three middleware for your routes: `RequireTwoFactorEnabled`, `ConfirmTwoFactorCode`, and `ThrottleWithTwoFactor`. Each one is generic over your user model.

> [!IMPORTANT]
>
> To avoid unexpected results, middleware only act on authenticated users of the given type. Guests bypass any 2FA logic.

### Require 2FA

If you need to ensure the User has Two-Factor Authentication enabled before entering a given route, you can use the `RequireTwoFactorEnabled` middleware. Users who have 2FA disabled will be redirected to `/2fa/notice` by default, while JSON clients receive `403 Forbidden`.

```rust
use laracrust_two_factor::RequireTwoFactorEnabled;

route.middleware(RequireTwoFactorEnabled::<User>::new()).group(|route| {
    route.get("/system/settings", settings::show);
});
```

You can implement the notice page easily with the `two-factor::notice` view included in this package, optionally with a URL to point the user to enable 2FA:

```rust
use laravel::view::{View, data, view};

pub async fn notice() -> View {
    view("two-factor::notice", data! { url => "/settings/2fa" })
}

route.get("/2fa/notice", notice);
```

To redirect elsewhere, use `RequireTwoFactorEnabled::<User>::redirect_to("/somewhere")`.

### Confirm 2FA

Much like confirming a password, you can also ask the user to confirm entering a route by issuing a 2FA Code with the `ConfirmTwoFactorCode` middleware.

```rust
use laracrust_two_factor::ConfirmTwoFactorCode;

route.middleware(ConfirmTwoFactorCode::<User>::new()).group(|route| {
    route.get("/api/token", tokens::show);
    route.post("/api/token/delete", tokens::delete);
});
```

The middleware will redirect the user to `/2fa/confirm` by default, but you can change it with `redirect_to()`. To implement the receiving routes, TwoFactor comes with the `confirm_form` and `confirm` handlers, and a view you can use for a quick start.

```rust
use laracrust_two_factor::http::controllers;
use laravel::auth::Authenticate;
use laravel::http::middleware::Throttle;

route.middleware(Authenticate).group(|route| {
    route.get("/2fa/confirm", controllers::confirm_form);
    route.post("/2fa/confirm", controllers::confirm::<User>).middleware(Throttle::per_minute(5));
});
```

Since a user without 2FA enabled won't be asked for a code, you can combine the middleware with `RequireTwoFactorEnabled` to ensure confirming is mandatory for users without 2FA enabled.

```rust
route
    .middleware(RequireTwoFactorEnabled::<User>::new())
    .middleware(ConfirmTwoFactorCode::<User>::new())
    .group(|route| {
        route.get("/api/token", tokens::show);
    });
```

#### Force confirmation

When users confirm with their TOTP code, the middleware will [remember the confirmation](#confirmation-middleware) for a set amount of time.

You may _always_ force a confirmation, even if the user already confirmed, using `force()`.

```rust
route.middleware(ConfirmTwoFactorCode::<User>::new().force()).group(|route| {
    route.get("/api/important-token", tokens::show);
});
```

### Throttling Middleware

This library includes a throttling middleware. It will ask for a TOTP confirmation once the number of Requests done to the application exceed a default threshold.

To enable it, set the `OTP_THROTTLE` environment variable to `true`, and append it to the `web` middleware group, since the package can't know your user type:

```dotenv
OTP_THROTTLE=true
```

```rust
use laracrust_two_factor::ThrottleWithTwoFactor;

Application::configure().with_middleware(|middleware, _| {
    middleware.web(|web| {
        web.append(ThrottleWithTwoFactor::<User>::new());
    });
});
```

Alternatively, you can enable it and also set the threshold using `{tries},{decay}` notation. For example, to change the threshold to a maximum of 3 requests each 15 seconds.

```dotenv
OTP_THROTTLE=3,15
```

Throttled users are redirected to `/2fa/throttle`. Route the included handlers there:

```rust
route.get("/2fa/throttle", controllers::throttle_form);
route.post("/2fa/throttle", controllers::throttle_confirm::<User>);
```

Once the user confirms a code, the throttler is bypassed for 10 minutes. You may configure the rest in the [configuration](#throttling).

> [!IMPORTANT]
>
> The Throttling Middleware uses your application [Rate Limiter](https://github.com/laravel/rust-framework/blob/main/docs/rate-limiting.md), and therefore its cache store.

#### Using a custom throttle key

By default, the key to throttle the request is generated using the IP. You may want to create your own key based on the request by setting a function in `throttle.key`. For example, you may add a string to differentiate multiple users from the same IP.

```rust
Application::configure().with_config(|config, _| {
    config.section_mut::<TwoFactorConfig>().throttle.key = |request| {
        format!("{}|{}", request.ip(), request.header("x-tenant").unwrap_or_default())
    };
});
```

#### Determining if the request should be throttled

You may programmatically decide which requests count by setting a function in `throttle.should_throttle`.

```rust
config.section_mut::<TwoFactorConfig>().throttle.should_throttle = |request| {
    !request.path().starts_with("/assets")
};
```

To clear the attempts of a request, call `ThrottleWithTwoFactor::<User>::clear_attempts(&request).await?`.

## Validation

Sometimes you may want to manually trigger a TOTP validation in any part of your application for the authenticated user. You can validate a TOTP code for a user using the `TotpCode` rule.

A rule cannot reach the request in Laravel Rust, so give the user to the rule from the `rules` function of the input:

```rust
use laracrust_two_factor::TotpCode;
use laravel::validation::{Rule, Rules, ValidatesRequest};

#[laravel::input]
pub struct CheckTotp {
    #[validate(required)]
    code: String,
}

impl ValidatesRequest for CheckTotp {
    async fn authorize(request: &Request) -> laravel::Result<bool> {
        request.authenticated().await
    }

    async fn rules(&self, request: &Request, rules: Rules) -> laravel::Result<Rules> {
        let user = request.user::<User>().await?;

        Ok(rules.field("code", [Rule::custom(TotpCode::new(user))]))
    }
}

pub async fn check_totp(Valid(form): Valid<CheckTotp>) -> laravel::Result<()> {
    // ...
}
```

This rule will succeed only if it receives a user, the user has Two-Factor Authentication enabled, and the code is correct or is a recovery code.

> [!TIP]
>
> You can enforce the rule to NOT use recovery codes using `TotpCode::code_only(user)`.

## Translations

The crate ships fixed English messages and does not use Laravel's translations yet. The lines are constants in `laracrust_two_factor::messages`, used by the views and responses.

```rust
use laracrust_two_factor::messages;

Redirect::back().with("message", messages::SUCCESS)
```

To show other languages, [override the views](#views).

## Views

The package views are embedded under the `two-factor` namespace: `layout`, `form`, `confirm`, `login`, and `notice`. To change them, copy them to `resources/views/vendor/two-factor/` in your application.

## Configuration

To further configure the package, change the `TwoFactorConfig` section in `with_config`. These are the defaults:

```rust
use laracrust_two_factor::TwoFactorConfig;

Application::configure().with_config(|config, _| {
    let two_factor = config.section_mut::<TwoFactorConfig>();

    two_factor.cache.store = None;               // Default store
    two_factor.cache.prefix = "2fa.code".into();
    two_factor.recovery.enabled = true;
    two_factor.recovery.codes = 10;
    two_factor.recovery.length = 8;
    two_factor.safe_devices.enabled = false;
    two_factor.safe_devices.cookie = "_2fa_remember".into();
    two_factor.safe_devices.max_devices = 3;
    two_factor.safe_devices.expiration_days = 14;
    two_factor.confirm.key = "_2fa".into();
    two_factor.confirm.time = Some(60 * 3);      // Minutes
    two_factor.login.view = "two-factor::login".into();
    two_factor.login.key = "_2fa_login".into();
    two_factor.login.flash = true;
    two_factor.secret_length = 20;
    two_factor.issuer = None;                    // OTP_TOTP_ISSUER, or the app name
    two_factor.totp.digits = 6;
    two_factor.totp.seconds = 30;
    two_factor.totp.window = 1;
    two_factor.totp.algorithm = Algorithm::Sha1;
    two_factor.qr_code.size = 400;
    two_factor.qr_code.margin = 4;
    two_factor.throttle.enabled = false;         // OTP_THROTTLE
    two_factor.throttle.tries = 6;
    two_factor.throttle.decay = 60;              // Seconds
    two_factor.throttle.session_key = "_totp_throttle".into();
    two_factor.throttle.redirect = "/2fa/throttle".into();
    two_factor.throttle.lifetime = 10;           // Minutes
});
```

### Cache Store

[RFC 6238](https://tools.ietf.org/html/rfc6238#section-5) states that one-time passwords shouldn't be able to be usable more than once, even if is still inside the time window. For this, the package uses the cache to ensure the same code cannot be used again.

You can change the store to use, which is the default used by your application, and the prefix to use as cache keys, in case of collisions.

### Recovery

Recovery codes handling are enabled by default, but you can disable it. If you do, ensure Users can authenticate by other means, like sending an email with a link to a signed URL that logs them in and disables Two-Factor Authentication, or SMS.

The number and length of codes generated is configurable. 10 Codes of 8 random characters are enough for most authentication scenarios.

### Safe devices

Enabling this option will allow the application to "remember" a device using a cookie, allowing it to bypass Two-Factor Authentication once a code is verified in that device. When the User logs in again in that device, it won't be prompted for a 2FA Code again.

The device is remembered when the request with the valid code also fills the `safe_device` input, like a "Remember this device" checkbox.

The cookie contains a random value which is checked against a list of safe devices saved for the authenticating user. It's considered a safe device if the value matches and has not expired.

There is a limit of devices that can be saved, but usually three is enough (phone, tablet and PC). New devices will displace the oldest devices registered. Devices are considered no longer "safe" until a set amount of days.

> [!TIP]
>
> When disabling Two-Factor Authentication, the list of safe devices is always flushed.

### Confirmation Middleware

These control which key to use in the session for handling the [`ConfirmTwoFactorCode` middleware](#confirm-2fa), and the expiration time in minutes. Set `time` to `None` to remember the confirmation for the whole session.

### Login Helper

This controls the login helper configuration, like the view to render, the session key to hold the login input (like email and password), and if it should store these credentials using `flash` or just `put`.

About the use of `flash`, you may disable it if you expect other requests during login, like it may happen with Inertia, but this may keep the login input in the session, which in some cases may be undesirable.

### Secret length

This controls the length (in bytes) used to create the Shared Secret. While a 160-bit shared secret is enough, you can tighten or loosen the secret length to your liking.

It's recommended to use 128-bit or 160-bit because some Authenticator apps may have problems with non-RFC-recommended lengths.

### TOTP Configuration

This controls TOTP code generation and verification mechanisms:

* Issuer: The name of the issuer of the TOTP. Default is the application name.
* TOTP Digits: The amount of digits to ask for TOTP code.
* TOTP Seconds: The number of seconds a code is considered valid.
* TOTP Window: Additional steps of seconds to keep a code as valid.
* TOTP Algorithm: `Sha1`, `Sha256` or `Sha512`.

These configuration values are always URL-encoded and passed down to the authentication app as URI parameters:

    otpauth://totp/Laravel%3Ataylor%40laravel.com?issuer=Laravel&label=Laravel%3Ataylor%40laravel.com&secret=THISISMYSECRETPLEASEDONOTSHAREIT&algorithm=SHA1&digits=6&period=30

These values are saved in each 2FA record inside the application. Changes will only take effect for new activations.

> [!WARNING]
>
> Do not edit these parameters if you plan to use publicly available Authenticator apps, since some of them **may not support non-standard configuration**, like more digits, different period of seconds or other algorithms.

### QR Code Configuration

This controls the size and margin used to create the QR Code, which are created as SVG.

### Throttling

This configures the [throttling middleware](#throttling-middleware): the requests allowed and their window, the path to redirect the user once throttled, where in the session to save this data, and how many minutes to bypass the throttler after the user confirms a code.

## Custom TOTP Label

You may change how your model creates a TOTP Label, which is shown to the user on its authenticator, overriding `two_factor_issuer()` and `two_factor_user_identifier()`.

```rust
impl TwoFactorAuthenticatable for User {
    fn two_factor_issuer(&self) -> String {
        "admin.myapp.com".to_owned()
    }

    fn two_factor_user_identifier(&self) -> String {
        self.name.clone()
    }
}
```

The above will render `admin.myapp.com:John Doe`.

## Migration

The package migration creates the `two_factor_authentications` table, and runs with your application migrations through `laravel migrate`. Each row points to its user through the `authenticatable_type` and `authenticatable_id` columns, where the type is your model's morph name (`user` for `User`, or the one set with `#[model(morph = "..")]`).

To add custom columns, write a migration of your own that alters the table:

```rust
// database/migrations/2026_12_05_000000_add_alias_to_two_factor_authentications_table.rs
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("two_factor_authentications", |table| {
            table.string("alias").nullable();
        })
        .await
}
```

## Worker compatibility

- There are no singletons using a stale application instance.
- There are no singletons using a stale config instance.
- There are no singletons using a stale request instance.
- There are no static properties written during a request.

There should be no problems using this package across workers and queue jobs.

## Laravel Boost compatibility

This package includes Laravel Boost AI Guidelines for your agents, and the following AI Skills:

- Login and confirmation

* `resources/boost/guidelines/core.md`
* `resources/boost/skills/login/SKILL.md`

> [!NOTE]
>
> `laravel-rust` 0.7 does not yet include a package Boost consumer command (equivalent to `php artisan boost:update`). These files are pickup-ready for when framework support lands, and are usable directly by AI coding agents reading this repository today.

## Deviations from PHP

This port follows Laravel Rust idioms where they diverge from PHP Laravel:

| Area | PHP (`laragear/two-factor`) | Rust (`laracrust-two-factor`) | Reason |
|---|---|---|---|
| User integration | `TwoFactorAuthenticatable` contract + `TwoFactorAuthentication` trait with a cached `morphOne` relation | `TwoFactorAuthenticatable` trait with async default methods; each call reads the row | Package models can't declare a `#[morph_to]` over application models |
| Morph key | Default morph key type, configurable to UUID/ULID | `i64` keys (`Authenticatable<Id = i64>`) | The `table.morphs()` column is a big integer |
| Custom table / migration | `$useTable`, migration class with `addCustomColumns()` | Fixed `two_factor_authentications` table; alter it with your own migration | Model tables are compile-time |
| Install command | `two-factor:install` publishing files | Migration, views, and config register through the provider | No `vendor:publish` in Laravel Rust |
| Configuration | `config/two-factor.php` | `TwoFactorConfig` section, env `OTP_TOTP_ISSUER` and `OTP_THROTTLE` | Code-set configuration |
| Recovery code generator | `generateRecoveryCodesUsing()` static callback | `recovery.generator` config function | No writable statics |
| Throttle callbacks | `ThrottleWithTwoFactor::$key` / `$shouldThrottle` statics | `throttle.key` / `throttle.should_throttle` config functions | No writable statics |
| Throttle registration | Registered globally by the provider | Appended by the application to the `web` group | The middleware needs the user type |
| Throttle flow | Session `expires_at` bypass set when throttled | Bypass set after confirming the code; the form `404`s unless throttled | Fixes a bypass that started before confirming |
| `shouldThrottle` returning `false` | Still throttles | Skips counting | Matches the documented intent |
| Middleware aliases | `2fa.enabled:route`, `2fa.confirm:route,force` | `RequireTwoFactorEnabled::<User>::redirect_to(..)`, `ConfirmTwoFactorCode::<User>::new().force()` | No string middleware aliases; routes are paths |
| Login helper | `Auth2FA::attempt($credentials)` returns `bool`, throws `HttpResponseException` | `TwoFactorLogin::new(&auth, &request).attempt(login, password, remember)` returns `Option<Verification>`, fails with `TwoFactorError::CodeRequired` rendered by the provider | No response exceptions; credentials are the guard's login and password |
| Guard selection | `guard($name)` | Removed | One session guard per application |
| Safe device cookie | Queued with `cookie()->queue()` | Returned to the caller to attach with `with_cookie` | No cookie queue |
| Safe device bypass flag | `wasTwoFactorBypassedBySafeDevice()` on the user | `Verification::SafeDevice` / `bypassed_by_safe_device()` | No per-request user state |
| `TwoFactor::hasCode()` closures | Callbacks for `Auth::attemptWhen()` | `TwoFactor::new().validate(&user, &request)` | No `attemptWhen` |
| Validation rule | `totp`, `totp:code` string rules | `TotpCode::new(user)` / `code_only(user)`, added in `ValidatesRequest::rules` | Typed rules. `Field::request` is private in laravel-rust 0.7, so the rule cannot reach the request and receives the user instead |
| `makeTwoFactorCode($at, $offset)` | Any date | `make_two_factor_code(offset)`; `TwoFactorAuthentication::make_code_at(at, offset)` for other times | Time travel covers tests |
| Used-code cache | `has` then `set` | Atomic `add` | Prevents a replay race across workers |
| `otpauth://` URI | No `period` parameter | Adds `period` | Apps default to 30 seconds otherwise |
| QR margin | Exact margin | Standard quiet zone when the margin is above zero | The `qrcode` crate only toggles it |
| Translations | Publishable `lang/` files | English constants in `messages` | The crate ships fixed English messages and does not use Laravel's translations yet |
| Facade | `Auth2FA` | Removed | No facades |

## Security

When using the [Login Helper](#logging-in), credentials are saved encrypted into the session. This can be undesirable for some applications. While this mechanism exists for convenience, you are welcome to create your own 2FA authentication flow with this package to avoid _flashing_ the credentials.

One alternative is to use `ConfirmTwoFactorCode` site-wide, and set `confirm.time` to `None`.

If you discover any security-related issues, please email darkghosthunter@gmail.com instead of using the issue tracker.

# License

This specific package version is licensed under the terms of the [MIT License](LICENSE), at the time of publishing.

[Laravel](https://laravel.com) is a Trademark of [Taylor Otwell](https://github.com/TaylorOtwell/). Copyright © 2011–2026 Laravel LLC.
