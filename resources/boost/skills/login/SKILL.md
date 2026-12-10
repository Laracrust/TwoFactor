---
name: laracrust-two-factor-login
description: "Use this skill when logging users in with Two-Factor codes, confirming codes before routes, or throttling with Two-Factor in Laravel Rust."
---

## Log in with a Two-Factor code

Use `TwoFactorLogin` in the login handler. Make the credential fields optional with `#[serde(default)]`, because the code form posts only `2fa_code` and the helper reuses the credentials it stored encrypted in the session.

```rust
use laracrust_two_factor::TwoFactorLogin;
use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::validation::invalid;

#[laravel::input]
pub struct Login {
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
        invalid!(email => "These credentials do not match our records.");
    };

    let redirect = Redirect::intended(dashboard::show, ()).into_response();

    Ok(match login.take_cookie() {
        Some(cookie) => redirect.with_cookie(cookie),
        None => redirect,
    })
}
```

- `attempt` returns `None` for wrong credentials, and fails with `TwoFactorError::CodeRequired` when the code is missing or wrong. Let the error propagate with `?`: the provider renders the `two-factor::login` view, a redirect (`.redirect(path)`), or `422` JSON.
- Always attach `take_cookie()` to the response; Laravel Rust has no cookie queue, so a safe device cookie is lost otherwise.
- Use `login.bypassed_by_safe_device()` to know whether the code was skipped.
- Always add `.middleware(Throttle::per_minute(5))` to the login route, because a wrong code costs the attacker nothing otherwise.

## Confirm a code before entering routes

```rust
use laracrust_two_factor::{ConfirmTwoFactorCode, RequireTwoFactorEnabled, http::controllers};
use laravel::http::middleware::Throttle;

route.middleware(Authenticate).group(|route| {
    route.get("/2fa/confirm", controllers::confirm_form);
    route.post("/2fa/confirm", controllers::confirm::<User>).middleware(Throttle::per_minute(5));
});

route
    .middleware(RequireTwoFactorEnabled::<User>::new())
    .middleware(ConfirmTwoFactorCode::<User>::new())
    .group(|route| {
        route.get("/api/token", tokens::show);
    });
```

- `ConfirmTwoFactorCode` lets users without Two-Factor Authentication through; pair it with `RequireTwoFactorEnabled` when confirming must be mandatory.
- Use `.force()` to ask on every request, and `redirect_to(path)` to change the form path.

## Validate a code in an input

A rule cannot reach the request, so add `TotpCode` with the user from the input's `rules` function:

```rust
use laracrust_two_factor::TotpCode;
use laravel::validation::{Rule, Rules, ValidatesRequest};

#[laravel::input]
pub struct CheckCode {
    #[validate(required)]
    code: String,
}

impl ValidatesRequest for CheckCode {
    async fn authorize(request: &Request) -> laravel::Result<bool> {
        request.authenticated().await
    }

    async fn rules(&self, request: &Request, rules: Rules) -> laravel::Result<Rules> {
        let user = request.user::<User>().await?;

        Ok(rules.field("code", [Rule::custom(TotpCode::new(user))]))
    }
}
```

Use `TotpCode::code_only(user)` to reject recovery codes. Validate with `Valid<T>` or `request.validate()`, never `request.parse()`, which skips rules.

## Throttle with Two-Factor

Append `ThrottleWithTwoFactor::<User>::new()` to the `web` group in `with_middleware`, enable it with `OTP_THROTTLE=true` (or `tries,decay`), and route `controllers::throttle_form` and `controllers::throttle_confirm::<User>` at `/2fa/throttle`.
