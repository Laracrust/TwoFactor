//! The [`TwoFactorLogin`] helper, which logs users in while asking for their Two-Factor code.

use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::http::Request;
use serde::{Deserialize, Serialize};

use crate::authenticatable::TwoFactorAuthenticatable;
use crate::config::TwoFactorConfig;
use crate::error::TwoFactorError;
use crate::messages::TOTP_CODE;
use crate::two_factor::{TwoFactor, Verification, input_of};

/// Login credentials kept encrypted in the session while the user types the code.
#[derive(Serialize, Deserialize)]
struct Pending {
    /// Encrypted login, such as the email.
    login: String,
    /// Encrypted password.
    password: String,
    /// Whether the user asked to be remembered.
    remember: bool,
}

/// Logs users in, asking for the Two-Factor code when they have it enabled, like PHP's `Auth2FA`
/// facade and `TwoFactorLoginHelper`.
///
/// When the credentials are valid but the code is missing or wrong, the credentials are encrypted
/// into the session and the attempt fails with [`TwoFactorError::CodeRequired`], which renders the
/// code form. The form posts the code alone; the next attempt reuses the stored credentials.
///
/// ```ignore
/// use laracrust_two_factor::TwoFactorLogin;
/// use laravel::auth::Auth;
/// use laravel::hash::Password;
/// use laravel::prelude::*;
/// use laravel::validation::invalid;
///
/// pub async fn login(auth: Auth<User>, request: Request) -> laravel::Result<Response> {
///     let form: Login = request.parse()?;
///     let password = Password::from(form.password);
///
///     let Some(mut login) = TwoFactorLogin::new(&auth, &request)
///         .attempt(&form.email, &password, form.remember)
///         .await?
///     else {
///         invalid!(email => "These credentials do not match our records.");
///     };
///
///     let redirect = Redirect::intended(dashboard::show, ()).into_response();
///
///     Ok(match login.take_cookie() {
///         Some(cookie) => redirect.with_cookie(cookie),
///         None => redirect,
///     })
/// }
/// ```
pub struct TwoFactorLogin<'a, U: TwoFactorAuthenticatable> {
    /// Session guard that validates the credentials and logs the user in.
    auth: &'a Auth<U>,
    /// Current request, holding the code and the session.
    request: &'a Request,
    /// View rendered to ask for the code.
    view: String,
    /// Session key of the stored credentials.
    session_key: String,
    /// Whether the credentials are flashed instead of put.
    flash: bool,
    /// Request field holding the code.
    input: String,
    /// Custom message for a wrong code.
    message: Option<String>,
    /// Path to redirect to instead of rendering the view.
    redirect: Option<String>,
}

impl<'a, U: TwoFactorAuthenticatable> TwoFactorLogin<'a, U> {
    /// Builds the helper with the `login` configuration defaults.
    pub fn new(auth: &'a Auth<U>, request: &'a Request) -> Self {
        let config = laravel::config();
        let login = &config.section::<TwoFactorConfig>().login;

        Self {
            auth,
            request,
            view: login.view.clone(),
            session_key: login.key.clone(),
            flash: login.flash,
            input: "2fa_code".to_owned(),
            message: None,
            redirect: None,
        }
    }

    /// Renders another view to ask for the code.
    #[must_use]
    pub fn view(mut self, view: impl Into<String>) -> Self {
        self.view = view.into();
        self
    }

    /// Shows another message when the code is wrong.
    #[must_use]
    pub fn message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    /// Reads the code from another request field.
    #[must_use]
    pub fn input(mut self, input: impl Into<String>) -> Self {
        self.input = input.into();
        self
    }

    /// Stores the credentials under another session key.
    #[must_use]
    pub fn session_key(mut self, key: impl Into<String>) -> Self {
        self.session_key = key.into();
        self
    }

    /// Redirects to `path` to ask for the code, instead of rendering the view.
    #[must_use]
    pub fn redirect(mut self, path: impl Into<String>) -> Self {
        self.redirect = Some(path.into());
        self
    }

    /// Validates the credentials and the Two-Factor code, logging the user in when both pass.
    ///
    /// Empty `login` or `password` fall back to the credentials stored by a previous attempt, so
    /// the code form only posts the code. Returns `None` when the credentials are wrong.
    ///
    /// # Errors
    ///
    /// Fails with [`TwoFactorError::CodeRequired`] when the credentials are valid but the code is
    /// missing or wrong, and with other errors when the session, database, or cache fail.
    pub async fn attempt(
        self,
        login: &str,
        password: &Password,
        remember: bool,
    ) -> laravel::Result<Option<Verification>> {
        let session = self.request.session()?;
        let pending = session.pull::<Pending>(&self.session_key);

        let (login, password, remember) = match &pending {
            Some(pending) => (
                filled_or(login, &pending.login)?,
                filled_or(password.as_str(), &pending.password)?,
                pending.remember || remember,
            ),
            None => (login.to_owned(), password.as_str().to_owned(), remember),
        };

        let password = Password::from(password);

        let Some(user) = self.auth.validate(&login, &password).await? else {
            return Ok(None);
        };

        let verification = TwoFactor::new()
            .input(&self.input)
            .validate(&user, self.request)
            .await?;

        if verification.passed() {
            self.auth.login(&user).remember(remember).await?;
            return Ok(Some(verification));
        }

        let pending = Pending {
            login: laravel::crypt::encrypt(&login)?,
            password: laravel::crypt::encrypt(password.as_str())?,
            remember,
        };

        if self.flash {
            session.flash(&self.session_key, pending);
        } else {
            session.put(&self.session_key, pending);
        }

        // A first attempt without a code shows the form without an error, like PHP.
        let message = if input_of(self.request).contains_key(&self.input) {
            self.message.unwrap_or_else(|| TOTP_CODE.to_owned())
        } else {
            String::new()
        };

        Err(TwoFactorError::CodeRequired {
            input: self.input,
            message,
            view: self.view,
            redirect: self.redirect,
        }
        .into())
    }
}

/// Returns `value`, or the decrypted `stored` value when `value` is empty.
fn filled_or(value: &str, stored: &str) -> laravel::Result<String> {
    if value.is_empty() {
        laravel::crypt::decrypt(stored)
    } else {
        Ok(value.to_owned())
    }
}
