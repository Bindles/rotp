//! HOTP and TOTP one-time passwords, shaped like Ruby's `rotp` gem.
//!
//! This crate implements RFC 4226 (HOTP) and RFC 6238 (TOTP) with Base32
//! secrets, SHA-1/SHA-256/SHA-512, drift windows and `otpauth://` provisioning
//! URIs. It is framework-agnostic and has no I/O or clock dependency: pass the
//! Unix time explicitly so tests and callers stay deterministic.
//!
//! ```
//! use rotp::Totp;
//!
//! let totp = Totp::from_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
//! // RFC 6238 test vector at Unix time 59 (6-digit SHA-1 code).
//! assert_eq!(totp.generate_at(59), "287082");
//! assert!(totp.verify_at("287082", 59, 0));
//! assert!(!totp.verify_at("000000", 59, 0));
//! ```
//!
//! # Limits
//!
//! - No QR rendering; use [`Totp::provisioning_uri`] with an external QR crate.
//! - No random secret generator (the `rotp` gem's `Base32.random`); generate
//!   bytes with your RNG of choice and pass them to [`Totp::new`].
//! - Secrets are `Vec<u8>`; no key zeroization is performed.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use thiserror::Error;

/// Hash algorithms supported by HOTP/TOTP (RFC 6238).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Algorithm {
    /// HMAC-SHA-1 (default, required by RFC 4226 and most authenticator apps).
    #[default]
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl Algorithm {
    /// Uppercase name used in `otpauth://` provisioning URIs.
    pub fn as_str(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors returned by this crate.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RotpError {
    /// The Base32 secret is malformed (bad character, bad length or padding).
    #[error("invalid base32 secret")]
    InvalidBase32,
    /// The digit count is not 6, 7 or 8.
    #[error("invalid digit count {0}: expected 6, 7 or 8")]
    InvalidDigits(usize),
    /// The TOTP period is zero.
    #[error("invalid period: must be at least 1 second")]
    InvalidPeriod,
}

/// RFC 4648 Base32 encoding and decoding for shared secrets.
pub mod base32 {
    use super::RotpError;

    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /// Encode bytes as uppercase RFC 4648 Base32 with `=` padding to a
    /// multiple of 8 characters.
    pub fn encode(input: &[u8]) -> String {
        let mut out = String::with_capacity(input.len().div_ceil(5) * 8);
        let mut buffer: u32 = 0;
        let mut bits: u32 = 0;

        for &byte in input {
            buffer = (buffer << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                let index = ((buffer >> bits) & 0x1f) as usize;
                out.push(ALPHABET[index] as char);
            }
            buffer &= mask(bits);
        }
        if bits > 0 {
            let index = ((buffer << (5 - bits)) & 0x1f) as usize;
            out.push(ALPHABET[index] as char);
        }
        while out.len() % 8 != 0 {
            out.push('=');
        }
        out
    }

    /// Decode RFC 4648 Base32.
    ///
    /// Accepts lowercase letters, ignores ASCII whitespace and allows the
    /// trailing `=` padding to be omitted or present. Non-zero trailing bits
    /// and invalid characters are rejected with [`RotpError::InvalidBase32`].
    pub fn decode(input: &str) -> Result<Vec<u8>, RotpError> {
        let cleaned: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if cleaned.is_empty() {
            return Ok(Vec::new());
        }

        let trimmed = cleaned.trim_end_matches('=');
        let padding = cleaned.len() - trimmed.len();

        if trimmed.contains('=') {
            return Err(RotpError::InvalidBase32);
        }

        let remainder = trimmed.len() % 8;
        if padding > 0 {
            if cleaned.len() % 8 != 0 {
                return Err(RotpError::InvalidBase32);
            }
            let expected = match remainder {
                0 => 0,
                2 => 6,
                4 => 4,
                5 => 3,
                7 => 1,
                _ => return Err(RotpError::InvalidBase32),
            };
            if padding != expected {
                return Err(RotpError::InvalidBase32);
            }
        } else if !matches!(remainder, 0 | 2 | 4 | 5 | 7) {
            return Err(RotpError::InvalidBase32);
        }

        let mut out = Vec::with_capacity(trimmed.len() * 5 / 8);
        let mut buffer: u32 = 0;
        let mut bits: u32 = 0;

        for byte in trimmed.bytes() {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a',
                b'2'..=b'7' => byte - b'2' + 26,
                _ => return Err(RotpError::InvalidBase32),
            };
            buffer = (buffer << 5) | u32::from(value);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push(((buffer >> bits) & 0xff) as u8);
                buffer &= mask(bits);
            }
        }

        if bits > 0 && buffer != 0 {
            return Err(RotpError::InvalidBase32);
        }
        Ok(out)
    }

    fn mask(bits: u32) -> u32 {
        if bits == 0 {
            0
        } else {
            (1u32 << bits) - 1
        }
    }
}

/// Time-based one-time password generator/verifier (RFC 6238).
#[derive(Debug, Clone)]
pub struct Totp {
    secret: Vec<u8>,
    digits: usize,
    period: u64,
    algorithm: Algorithm,
}

/// Builder for [`Totp`]. Start with [`Totp::builder`].
#[derive(Debug, Clone)]
pub struct TotpBuilder {
    secret: Vec<u8>,
    digits: usize,
    period: u64,
    algorithm: Algorithm,
}

impl Totp {
    /// Create a TOTP with the defaults: 6 digits, 30-second period, SHA-1.
    pub fn new(secret: impl AsRef<[u8]>) -> Totp {
        Totp {
            secret: secret.as_ref().to_vec(),
            digits: 6,
            period: 30,
            algorithm: Algorithm::Sha1,
        }
    }

    /// Create a TOTP from a Base32-encoded secret, with default options.
    pub fn from_base32(secret: &str) -> Result<Totp, RotpError> {
        let bytes = base32::decode(secret)?;
        Ok(Totp::new(bytes))
    }

    /// Start a builder with the given secret and default options.
    pub fn builder(secret: impl AsRef<[u8]>) -> TotpBuilder {
        TotpBuilder {
            secret: secret.as_ref().to_vec(),
            digits: 6,
            period: 30,
            algorithm: Algorithm::Sha1,
        }
    }

    /// Number of digits in generated codes (6, 7 or 8).
    pub fn digits(&self) -> usize {
        self.digits
    }

    /// Period in seconds for each counter step.
    pub fn period(&self) -> u64 {
        self.period
    }

    /// Hash algorithm used for the HMAC.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Generate the code for a Unix timestamp (seconds since the epoch).
    pub fn generate_at(&self, unix_seconds: u64) -> String {
        hotp_code(
            &self.secret,
            unix_seconds / self.period,
            self.digits,
            self.algorithm,
        )
    }

    /// Verify `code` at `unix_seconds`, also checking `drift` counter steps
    /// before and after the current step (`drift = 1` checks three windows:
    /// -1, 0 and +1).
    ///
    /// Whitespace around the code is ignored. The comparison is constant-time
    /// per candidate and all candidate windows are always checked.
    pub fn verify_at(&self, code: &str, unix_seconds: u64, drift: u32) -> bool {
        let counter = unix_seconds / self.period;
        let start = counter.saturating_sub(u64::from(drift));
        let end = counter.saturating_add(u64::from(drift));
        let mut matched = false;
        let mut step = start;
        loop {
            matched |= verify_hotp(&self.secret, code, step, self.digits, self.algorithm);
            if step == end {
                break;
            }
            step += 1;
        }
        matched
    }

    /// Build an `otpauth://totp/...` provisioning URI.
    ///
    /// The label is `{issuer}:{account}` with percent-encoding (spaces as
    /// `%20`; `:` and `@` kept readable). The secret is emitted as unpadded
    /// uppercase Base32. `algorithm`, `digits` and `period` are always included
    /// so the URI is unambiguous.
    pub fn provisioning_uri(&self, account: &str, issuer: &str) -> String {
        let label = format!("{issuer}:{account}");
        let secret = base32::encode(&self.secret);
        let secret = secret.trim_end_matches('=');
        format!(
            "otpauth://totp/{}?secret={}&issuer={}&algorithm={}&digits={}&period={}",
            percent_encode(&label, true),
            percent_encode(secret, false),
            percent_encode(issuer, false),
            self.algorithm.as_str(),
            self.digits,
            self.period
        )
    }
}

impl TotpBuilder {
    /// Set the number of digits. Validated by [`TotpBuilder::build`]:
    /// must be 6, 7 or 8.
    pub fn digits(mut self, digits: usize) -> Self {
        self.digits = digits;
        self
    }

    /// Set the time step in seconds. Validated by [`TotpBuilder::build`]:
    /// must be at least 1.
    pub fn period(mut self, period: u64) -> Self {
        self.period = period;
        self
    }

    /// Set the HMAC hash algorithm.
    pub fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Validate the options and build the [`Totp`].
    pub fn build(self) -> Result<Totp, RotpError> {
        if !(6..=8).contains(&self.digits) {
            return Err(RotpError::InvalidDigits(self.digits));
        }
        if self.period == 0 {
            return Err(RotpError::InvalidPeriod);
        }
        Ok(Totp {
            secret: self.secret,
            digits: self.digits,
            period: self.period,
            algorithm: self.algorithm,
        })
    }
}

/// Counter-based one-time password generator/verifier (RFC 4226).
#[derive(Debug, Clone)]
pub struct Hotp {
    secret: Vec<u8>,
    digits: usize,
    algorithm: Algorithm,
}

/// Builder for [`Hotp`]. Start with [`Hotp::builder`].
#[derive(Debug, Clone)]
pub struct HotpBuilder {
    secret: Vec<u8>,
    digits: usize,
    algorithm: Algorithm,
}

impl Hotp {
    /// Create an HOTP with the defaults: 6 digits, SHA-1.
    pub fn new(secret: impl AsRef<[u8]>) -> Hotp {
        Hotp {
            secret: secret.as_ref().to_vec(),
            digits: 6,
            algorithm: Algorithm::Sha1,
        }
    }

    /// Create an HOTP from a Base32-encoded secret, with default options.
    pub fn from_base32(secret: &str) -> Result<Hotp, RotpError> {
        let bytes = base32::decode(secret)?;
        Ok(Hotp::new(bytes))
    }

    /// Start a builder with the given secret and default options.
    pub fn builder(secret: impl AsRef<[u8]>) -> HotpBuilder {
        HotpBuilder {
            secret: secret.as_ref().to_vec(),
            digits: 6,
            algorithm: Algorithm::Sha1,
        }
    }

    /// Number of digits in generated codes (6, 7 or 8).
    pub fn digits(&self) -> usize {
        self.digits
    }

    /// Hash algorithm used for the HMAC.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Generate the code for an HOTP counter value.
    pub fn generate(&self, counter: u64) -> String {
        hotp_code(&self.secret, counter, self.digits, self.algorithm)
    }

    /// Verify `code` for an HOTP counter value.
    ///
    /// Whitespace around the code is ignored and the comparison is
    /// constant-time.
    pub fn verify(&self, code: &str, counter: u64) -> bool {
        verify_hotp(&self.secret, code, counter, self.digits, self.algorithm)
    }
}

impl HotpBuilder {
    /// Set the number of digits. Validated by [`HotpBuilder::build`]:
    /// must be 6, 7 or 8.
    pub fn digits(mut self, digits: usize) -> Self {
        self.digits = digits;
        self
    }

    /// Set the HMAC hash algorithm.
    pub fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Validate the options and build the [`Hotp`].
    pub fn build(self) -> Result<Hotp, RotpError> {
        if !(6..=8).contains(&self.digits) {
            return Err(RotpError::InvalidDigits(self.digits));
        }
        Ok(Hotp {
            secret: self.secret,
            digits: self.digits,
            algorithm: self.algorithm,
        })
    }
}

fn digest(algorithm: Algorithm, key: &[u8], message: &[u8]) -> Vec<u8> {
    type HmacSha1 = Hmac<Sha1>;
    type HmacSha256 = Hmac<Sha256>;
    type HmacSha512 = Hmac<Sha512>;

    match algorithm {
        Algorithm::Sha1 => {
            let mut mac = HmacSha1::new_from_slice(key).expect("HMAC accepts keys of any length");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        Algorithm::Sha256 => {
            let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        Algorithm::Sha512 => {
            let mut mac = HmacSha512::new_from_slice(key).expect("HMAC accepts keys of any length");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

/// RFC 4226 dynamic truncation over the HMAC of the 8-byte big-endian counter.
fn hotp_code(secret: &[u8], counter: u64, digits: usize, algorithm: Algorithm) -> String {
    let mac = digest(algorithm, secret, &counter.to_be_bytes());
    let offset = usize::from(mac[mac.len() - 1] & 0x0f);
    let binary = (u32::from(mac[offset] & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    let modulo = 10u32.pow(digits as u32);
    let code = binary % modulo;
    format!("{code:0width$}", width = digits)
}

fn verify_hotp(
    secret: &[u8],
    code: &str,
    counter: u64,
    digits: usize,
    algorithm: Algorithm,
) -> bool {
    let candidate = code.trim();
    if candidate.len() != digits || !candidate.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let expected = hotp_code(secret, counter, digits, algorithm);
    constant_time_eq(candidate.as_bytes(), expected.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Percent-encode a URI component. When `label` is true, `:` and `@` are kept
/// literal (valid in a path segment and expected in `issuer:account` labels).
fn percent_encode(input: &str, label: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 3);
    for byte in input.bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (label && matches!(byte, b':' | b'@'));
        if keep {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}
