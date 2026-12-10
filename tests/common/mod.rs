//! Shared test application, user model, and helpers for the `laracrust-two-factor` suites.

#![allow(dead_code)]

use laracrust_two_factor::{
    ConfirmTwoFactorCode, RequireTwoFactorEnabled, ThrottleWithTwoFactor, TotpCode,
    TwoFactorAuthenticatable, TwoFactorConfig, TwoFactorLogin, TwoFactorServiceProvider,
    http::controllers,
};
use laravel::Application;
use laravel::auth::{Auth, Authenticatable, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::{Password, PasswordHash};
use laravel::http::{IntoResponse, Request, Response};
use laravel::model::{self, create, model};
use laravel::time::Timestamp;
use laravel::validation::{Rule, Rules, Valid, ValidatesRequest};

/// Password every test user logs in with.
pub const PASSWORD: &str = "secret-password";

/// The application's user, with Two-Factor Authentication.
#[model]
#[derive(Authenticatable)]
pub struct User {
    /// Autoincrement key.
    pub id: i64,
    /// Display name.
    pub name: String,
    /// Login email.
    pub email: String,
    /// Bcrypt hash of [`PASSWORD`].
    #[serde(skip)]
    pub password: PasswordHash,
    /// Remember-me token.
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    /// When the row was created.
    pub created_at: Option<Timestamp>,
    /// When the row was last updated.
    pub updated_at: Option<Timestamp>,
}

impl TwoFactorAuthenticatable for User {
    fn two_factor_user_identifier(&self) -> String {
        self.email.clone()
    }
}

/// Login form; empty credentials fall back to the ones the helper stored.
#[laravel::input]
struct LoginForm {
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    remember: bool,
}

/// Logs the user in through [`TwoFactorLogin`], answering `"ok"` or `"bypassed"` on success.
async fn login(auth: Auth<User>, request: Request) -> laravel::Result<Response> {
    let form: LoginForm = request.parse()?;
    let password = Password::from(form.password);

    let Some(mut verification) = TwoFactorLogin::new(&auth, &request)
        .attempt(&form.email, &password, form.remember)
        .await?
    else {
        return Ok("failed".into_response());
    };

    let body = if verification.bypassed_by_safe_device() {
        "bypassed"
    } else {
        "ok"
    };

    Ok(match verification.take_cookie() {
        Some(cookie) => body.into_response().with_cookie(cookie),
        None => body.into_response(),
    })
}

/// Input checked by the `TotpCode` rule, accepting recovery codes.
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

/// Input checked by the `TotpCode` rule, rejecting recovery codes.
#[laravel::input]
pub struct CheckCodeOnly {
    #[validate(required)]
    code: String,
}

impl ValidatesRequest for CheckCodeOnly {
    async fn authorize(request: &Request) -> laravel::Result<bool> {
        request.authenticated().await
    }

    async fn rules(&self, request: &Request, rules: Rules) -> laravel::Result<Rules> {
        let user = request.user::<User>().await?;

        Ok(rules.field("code", [Rule::custom(TotpCode::code_only(user))]))
    }
}

/// Answers `"valid"` once `CheckCode` validates.
async fn check_code(Valid(_): Valid<CheckCode>) -> &'static str {
    "valid"
}

/// Answers `"valid"` once `CheckCodeOnly` validates.
async fn check_code_only(Valid(_): Valid<CheckCodeOnly>) -> &'static str {
    "valid"
}

/// A page any authenticated user may see.
async fn secret() -> &'static str {
    "secret"
}

/// Returns a test application builder: in-memory SQLite, the session guard, and the package
/// routes and middleware.
pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL", "sqlite::memory:"),
            ("DB_MAX_CONNECTIONS", "1"),
        ])
        .refresh_database()
        .with_providers(|providers| {
            providers.add(TwoFactorServiceProvider);
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/login", login);
                route.post("/check-code", check_code);
                route.post("/check-code-only", check_code_only);
                route.get("/2fa/confirm", controllers::confirm_form);
                route.post("/2fa/confirm", controllers::confirm::<User>);
                route
                    .middleware(RequireTwoFactorEnabled::<User>::new())
                    .group(|route| {
                        route.get("/requires-2fa", secret);
                    });
                route
                    .middleware(ConfirmTwoFactorCode::<User>::new())
                    .group(|route| {
                        route.get("/confirms-2fa", secret);
                    });
                route
                    .middleware(ConfirmTwoFactorCode::<User>::new().force())
                    .group(|route| {
                        route.get("/forces-2fa", secret);
                    });
            });
        })
}

/// Builds the default test application.
pub fn create() -> Application {
    configure().create()
}

/// Builds a test application that doesn't generate recovery codes.
pub fn create_without_recovery() -> Application {
    configure()
        .with_config(|config, _| {
            config.section_mut::<TwoFactorConfig>().recovery.enabled = false;
        })
        .create()
}

/// Builds a test application with an empty TOTP issuer.
pub fn create_without_issuer() -> Application {
    configure()
        .with_config(|config, _| {
            config.section_mut::<TwoFactorConfig>().issuer = Some(String::new());
        })
        .create()
}

/// Builds a test application whose issuer contains a colon.
pub fn create_with_colon_issuer() -> Application {
    configure()
        .with_config(|config, _| {
            config.section_mut::<TwoFactorConfig>().issuer = Some("Acme: Portal".to_owned());
        })
        .create()
}

/// Builds a test application with safe devices enabled.
pub fn create_with_safe_devices() -> Application {
    configure()
        .with_config(|config, _| {
            config.section_mut::<TwoFactorConfig>().safe_devices.enabled = true;
        })
        .create()
}

/// Builds a test application with throttling after 2 requests, and the throttle routes.
pub fn create_with_throttle() -> Application {
    configure()
        .with_config(|config, _| {
            let throttle = &mut config.section_mut::<TwoFactorConfig>().throttle;
            throttle.enabled = true;
            throttle.tries = 2;
        })
        .with_middleware(|middleware, _| {
            middleware.web(|web| {
                web.append(ThrottleWithTwoFactor::<User>::new());
            });
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/2fa/throttle", controllers::throttle_form);
                route.post("/2fa/throttle", controllers::throttle_confirm::<User>);
                route.get("/2fa/notice", notice);
            });
        })
        .create()
}

/// Renders the package notice view with a link.
async fn notice() -> laravel::view::View {
    laravel::view::view(
        "two-factor::notice",
        laravel::view::data! { url => "/settings/2fa" },
    )
}

/// Creates the `users` table the test [`User`] model reads.
pub async fn create_users_table() -> laravel::Result<()> {
    laravel::db::default_connection()?
        .schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.string("email").unique();
            table.string("password");
            table.remember_token();
            table.timestamps();
        })
        .await
}

/// Creates the users table and a user logging in with [`PASSWORD`].
pub async fn user() -> laravel::Result<User> {
    create_users_table().await?;

    create!(User {
        name: "John Doe",
        email: "john@doe.com",
        password: PASSWORD,
    })
    .await
}

/// Creates a user with Two-Factor Authentication enabled.
pub async fn user_with_two_factor() -> laravel::Result<User> {
    let user = user().await?;

    user.create_two_factor_auth().await?;

    // Confirm with the previous period's code, so tests can still use the current one once.
    let previous = user.make_two_factor_code(-1).await?.unwrap_or_default();
    assert!(user.confirm_two_factor_auth(&previous).await?);

    Ok(user)
}

/// Returns the code the user's authenticator would show now.
pub async fn current_code(user: &User) -> String {
    user.make_two_factor_code(0)
        .await
        .expect("the database answers")
        .unwrap_or_default()
}
