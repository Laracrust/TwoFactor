//! Time-based one-time password (RFC 6238) generation over HMAC-based codes (RFC 4226).
//!
//! [`Totp`] holds a shared secret and its TOTP settings, and makes or checks codes without any
//! framework service. The [`TwoFactorAuthentication`](crate::TwoFactorAuthentication) model builds
//! one from its columns, so most applications never construct it directly.
//!
//! ```
//! use laracrust_two_factor::{Algorithm, Totp};
//!
//! let totp = Totp::new("KS72XBTN5PEBGX2IWBMVW44LXHPAQ7L3", 6, 30, Algorithm::Sha1);
//!
//! assert_eq!(totp.code_at(1_747_310_400, 0), totp.code_at(1_747_310_429, 0));
//! assert_ne!(totp.code_at(1_747_310_400, 0), totp.code_at(1_747_310_400, 1));
//! ```

use std::fmt;

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Characters PHP's `rawurlencode` leaves untouched: ASCII letters, digits, and `-_.~`.
const RFC3986: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// HMAC hash function used to derive codes from the shared secret.
///
/// Stored lowercase (`"sha1"`, `"sha256"`, `"sha512"`) in the `algorithm` column, like the PHP
/// package, and written uppercase in the `otpauth://` URI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, laravel::Enum)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    /// HMAC-SHA1, the RFC 4226 default every authenticator app supports.
    #[default]
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
}

impl Algorithm {
    /// Returns the uppercase name authenticator apps expect in the `algorithm` URI parameter.
    pub const fn as_uri_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    /// Returns the HMAC digest of `message` keyed with `key`.
    fn hmac(self, key: &[u8], message: &[u8]) -> Vec<u8> {
        fn digest<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Vec<u8> {
            // HMAC accepts keys of any length, so `new_from_slice` cannot fail here.
            let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }

        match self {
            Self::Sha1 => digest::<Hmac<sha1::Sha1>>(key, message),
            Self::Sha256 => digest::<Hmac<sha2::Sha256>>(key, message),
            Self::Sha512 => digest::<Hmac<sha2::Sha512>>(key, message),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        })
    }
}

/// A Base32 shared secret with the settings that turn it into time-based codes.
///
/// Mirrors the PHP `HandlesCodes` and `SerializesSharedSecret` concerns without the cache: it only
/// makes codes, compares them in constant time, and serializes the secret as a URI or QR code.
#[derive(Clone, PartialEq, Eq)]
pub struct Totp {
    /// Uppercase Base32 shared secret, without padding.
    secret: String,
    /// Number of digits of each code.
    digits: u8,
    /// Seconds each code stays current.
    seconds: u8,
    /// HMAC hash function.
    algorithm: Algorithm,
}

impl Totp {
    /// Builds a TOTP generator from a Base32 `secret` and its settings.
    ///
    /// The secret is uppercased so lowercase input from authenticator exports still decodes. Digits
    /// are clamped to the 6 to 8 that RFC 4226 allows.
    pub fn new(secret: impl Into<String>, digits: u8, seconds: u8, algorithm: Algorithm) -> Self {
        Self {
            secret: secret.into().to_ascii_uppercase(),
            digits: digits.clamp(6, 8),
            seconds: seconds.max(1),
            algorithm,
        }
    }

    /// Generates a new uppercase Base32 secret from `length` random bytes.
    ///
    /// RFC 4226 recommends 20 bytes (160 bits), the package default.
    pub fn generate_secret(length: usize) -> String {
        let mut bytes = vec![0_u8; length];
        rand::fill(bytes.as_mut_slice());
        BASE32_NOPAD.encode(&bytes)
    }

    /// Returns the Base32 shared secret.
    pub fn secret(&self) -> &str {
        &self.secret
    }

    /// Returns the period, in seconds, that a code stays current.
    pub const fn seconds(&self) -> u8 {
        self.seconds
    }

    /// Returns the code for the period holding the Unix timestamp `at`, moved `offset` periods.
    ///
    /// An `offset` of `-1` returns the previous code, which is how the validation window accepts
    /// codes issued a few seconds before the period changed.
    pub fn code_at(&self, at: i64, offset: i64) -> String {
        self.code_for_counter(self.counter(at) + offset)
    }

    /// Returns whether `code` matches the period holding `at` or any of the `window` previous ones.
    ///
    /// Comparison runs in constant time, like PHP's `hash_equals`.
    pub fn verify(&self, code: &str, at: i64, window: u8) -> bool {
        if self.key().is_none() {
            return false;
        }

        (0..=i64::from(window)).any(|offset| {
            self.code_at(at, -offset)
                .as_bytes()
                .ct_eq(code.as_bytes())
                .into()
        })
    }

    /// Returns the Unix timestamp where the period `periods` steps after the one holding `at`
    /// starts.
    ///
    /// A used code is remembered until then, so it can't be replayed inside its window.
    pub fn period_start(&self, at: i64, periods: i64) -> i64 {
        (self.counter(at) + periods) * i64::from(self.seconds)
    }

    /// Returns the RFC 4226 counter, the number of whole periods since the Unix epoch.
    fn counter(&self, at: i64) -> i64 {
        at.div_euclid(i64::from(self.seconds))
    }

    /// Returns the decoded secret, or `None` when it is empty or not valid Base32.
    fn key(&self) -> Option<Vec<u8>> {
        BASE32_NOPAD
            .decode(self.secret.trim_end_matches('=').as_bytes())
            .ok()
            .filter(|key| !key.is_empty())
    }

    /// Runs the RFC 4226 dynamic truncation over the HMAC of `counter`.
    fn code_for_counter(&self, counter: i64) -> String {
        // An undecodable secret yields an empty key instead of panicking; `verify` rejects it.
        let key = self.key().unwrap_or_default();
        let hmac = self.algorithm.hmac(&key, &counter.to_be_bytes());

        // The last nibble picks 4 bytes; the top bit is masked so the number is never negative.
        let offset = usize::from(hmac[hmac.len() - 1] & 0x0F);
        let number = u32::from_be_bytes([
            hmac[offset] & 0x7F,
            hmac[offset + 1],
            hmac[offset + 2],
            hmac[offset + 3],
        ]);

        let digits = usize::from(self.digits);
        let modulo = 10_u64.pow(u32::from(self.digits));
        format!("{:0digits$}", u64::from(number) % modulo)
    }

    /// Returns the `otpauth://totp/` URI that authenticator apps import.
    ///
    /// `label` is usually `"{issuer}:{account}"`; the issuer parameter is the part before `:`.
    pub fn to_uri(&self, label: &str) -> String {
        let issuer = label.split(':').next().unwrap_or_default();
        let encode = |value: &str| utf8_percent_encode(value, RFC3986).to_string();

        format!(
            "otpauth://totp/{label}?issuer={issuer}&label={label}&secret={secret}&algorithm={algorithm}&digits={digits}&period={period}",
            label = encode(label),
            issuer = encode(issuer),
            secret = self.secret,
            algorithm = self.algorithm.as_uri_str(),
            digits = self.digits,
            period = self.seconds,
        )
    }

    /// Renders the `otpauth://` URI for `label` as an SVG QR code.
    ///
    /// `size` is the minimum width and height in pixels; a `margin` above zero adds the standard
    /// quiet zone around the code.
    pub fn to_qr(&self, label: &str, size: u32, margin: u32) -> String {
        // shortcut: the `qrcode` crate only toggles its 4-module quiet zone, so any margin above
        // zero renders the same; size the SVG through CSS when an exact margin matters.
        qrcode::QrCode::new(self.to_uri(label).as_bytes())
            .map(|code| {
                code.render::<qrcode::render::svg::Color<'_>>()
                    .min_dimensions(size, size)
                    .quiet_zone(margin > 0)
                    .build()
            })
            .unwrap_or_default()
    }

    /// Returns the secret split into space-separated groups of four characters.
    ///
    /// Easier to type by hand into an authenticator app, such as `"KS72 XBTN 5PEB ..."`.
    pub fn to_grouped_string(&self) -> String {
        self.secret
            .as_bytes()
            .chunks(4)
            .map(|chunk| String::from_utf8_lossy(chunk))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl fmt::Display for Totp {
    /// Writes the Base32 shared secret, like PHP's `__toString()`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.secret)
    }
}

impl fmt::Debug for Totp {
    /// Redacts the shared secret so it never reaches logs.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Totp")
            .field("secret", &"[redacted]")
            .field("digits", &self.digits)
            .field("seconds", &self.seconds)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B secret for SHA1: ASCII "12345678901234567890" in Base32.
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn matches_rfc_6238_sha1_vectors() {
        let totp = Totp::new(RFC_SECRET, 8, 30, Algorithm::Sha1);

        assert_eq!(totp.code_at(59, 0), "94287082");
        assert_eq!(totp.code_at(1_111_111_109, 0), "07081804");
        assert_eq!(totp.code_at(1_234_567_890, 0), "89005924");
        assert_eq!(totp.code_at(20_000_000_000, 0), "65353130");
    }

    #[test]
    fn matches_rfc_6238_sha256_and_sha512_vectors() {
        let sha256 = BASE32_NOPAD.encode(b"12345678901234567890123456789012");
        let sha512 = BASE32_NOPAD
            .encode(b"1234567890123456789012345678901234567890123456789012345678901234");

        assert_eq!(
            Totp::new(sha256, 8, 30, Algorithm::Sha256).code_at(59, 0),
            "46119246"
        );
        assert_eq!(
            Totp::new(sha512, 8, 30, Algorithm::Sha512).code_at(59, 0),
            "90693936"
        );
    }

    #[test]
    fn verifies_previous_codes_inside_the_window_only() {
        let totp = Totp::new(RFC_SECRET, 6, 30, Algorithm::Sha1);
        let previous = totp.code_at(1_000, -1);

        assert!(totp.verify(&previous, 1_000, 1));
        assert!(!totp.verify(&previous, 1_000, 0));
        assert!(!totp.verify(&totp.code_at(1_000, 1), 1_000, 1));
    }

    #[test]
    fn rejects_undecodable_and_empty_secrets() {
        for secret in ["KS72 XBTN", ""] {
            let totp = Totp::new(secret, 6, 30, Algorithm::Sha1);

            assert!(!totp.verify(&totp.code_at(1_000, 0), 1_000, 1));
        }
    }

    #[test]
    fn clamps_digits() {
        let totp = Totp::new(RFC_SECRET, 20, 30, Algorithm::Sha1);

        assert_eq!(totp.code_at(59, 0), "94287082");
    }

    #[test]
    fn builds_uri_like_php_rawurlencode() {
        let totp = Totp::new("ABCD", 6, 30, Algorithm::Sha1);

        assert_eq!(
            totp.to_uri("My App:john@doe.com"),
            "otpauth://totp/My%20App%3Ajohn%40doe.com?issuer=My%20App&label=My%20App%3Ajohn%40doe.com&secret=ABCD&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn groups_secret_and_renders_svg() {
        let totp = Totp::new(Totp::generate_secret(20), 6, 30, Algorithm::Sha1);

        assert_eq!(totp.secret().len(), 32);
        assert_eq!(totp.to_grouped_string().split(' ').count(), 8);
        assert!(totp.to_qr("App:me", 400, 4).contains("<svg"));
    }
}
