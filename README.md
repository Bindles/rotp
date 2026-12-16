# rotp

[![CI](https://github.com/Bindles/rotp/actions/workflows/ci.yml/badge.svg)](https://github.com/Bindles/rotp/actions/workflows/ci.yml)

HOTP and TOTP one-time passwords for Rust, shaped like Ruby's
[`rotp`](https://github.com/mdp/rotp) gem: Base32 secrets, RFC 4226 / RFC 6238
codes, drift windows and `otpauth://` provisioning URIs.

**Ports:** `rotp` (HOTP, TOTP, Base32, provisioning URI).

Part of [#rustports](https://github.com/Bindles/bindles#rust-ports-rustports).

Online: [GitHub][port-repo] · [Docs][port-docs] ·
[How and why][port-blog] · [Map][port-map].

[port-repo]: https://github.com/Bindles/rotp
[port-docs]: https://bindles-rust-ports-7k5h3q.freebuff.site/docs/rotp
[port-blog]: https://bindles-rust-ports-7k5h3q.freebuff.site/blog/rotp-how-and-why
[port-map]: https://github.com/Bindles/bindles#rust-ports-rustports

## Install

Not on crates.io yet. Use a git dependency:

```toml
[dependencies]
rotp = { git = "https://github.com/Bindles/rotp" }
```

Default dependencies: `hmac`, `sha1`, `sha2`, `thiserror`.

## Quick start

```rust
use rotp::{Algorithm, Hotp, Totp};

// TOTP with the defaults (6 digits, 30 s, SHA-1) from a Base32 secret.
let totp = Totp::from_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
assert_eq!(totp.generate_at(59), "287082");
assert!(totp.verify_at("287082", 59, 1)); // accept +/- 1 step of clock drift

// Custom options.
let totp8 = Totp::builder(b"12345678901234567890")
    .digits(8)
    .period(30)
    .algorithm(Algorithm::Sha256)
    .build()
    .unwrap();
assert_eq!(totp8.digits(), 8);

// HOTP.
let hotp = Hotp::new(b"12345678901234567890");
assert_eq!(hotp.generate(0), "755224");
assert!(hotp.verify("755224", 0));
```

## API

| Item | What it does |
|---|---|
| `base32::encode(&[u8]) -> String` | RFC 4648 uppercase Base32, padded to 8 chars. |
| `base32::decode(&str) -> Result<Vec<u8>, RotpError>` | Case-insensitive, ignores ASCII whitespace, accepts optional padding, rejects non-zero trailing bits. |
| `Algorithm` | `Sha1` (default), `Sha256`, `Sha512`. `as_str()` / `Display` give `SHA1` etc. |
| `Totp::new(secret)` | Defaults: 6 digits, 30 s period, SHA-1. |
| `Totp::from_base32(secret)` | Decode a Base32 secret, then `new`. |
| `Totp::builder(secret)` / `TotpBuilder` | Builder with `.digits(6..=8)`, `.period(>= 1)`, `.algorithm(..)`, `.build() -> Result<Totp, RotpError>`. |
| `Totp::digits()`, `period()`, `algorithm()` | Read back the configured options. |
| `Totp::generate_at(unix_seconds)` | Code for the 30 s (or custom) time step. |
| `Totp::verify_at(code, unix_seconds, drift)` | Check `-drift..=+drift` steps; trims whitespace; constant-time compare; checks every window. |
| `Totp::provisioning_uri(account, issuer)` | `otpauth://totp/...` URI. |
| `Hotp::new` / `from_base32` / `builder` / `HotpBuilder` | Same options without a period. |
| `Hotp::digits()`, `algorithm()` | Read back the configured options. |
| `Hotp::generate(counter)` / `verify(code, counter)` | RFC 4226 counter-based codes. |
| `Algorithm::as_str`, `Display` | `SHA1`, `SHA256` or `SHA512`; also used in provisioning URIs. |
| `RotpError` | `InvalidBase32`, `InvalidDigits(usize)`, `InvalidPeriod` (implements `Error` and `Display`). |

## Behaviour notes

- **RFC 4226 / 6238** dynamic truncation: HMAC over the 8-byte big-endian
  counter, offset = low nibble of the last digest byte, 31-bit big-endian
  integer at that offset, modulo `10^digits`, zero-padded to `digits`.
- TOTP counter = `unix_seconds / period`. Default 6 digits, 30 seconds, SHA-1.
- `verify*` compares in constant time, requires exactly `digits` ASCII digits
  (after trimming surrounding whitespace), and `Totp::verify_at` always checks
  all windows in the drift range.
- `provisioning_uri` emits `secret` as unpadded uppercase Base32 and always
  includes `secret`, `issuer`, `algorithm`, `digits`, `period`. The label
  `{issuer}:{account}` keeps `:` and `@` readable; spaces become `%20` and
  `/ ? & = # ,` are percent-encoded. The `issuer` query value is encoded as a
  normal query component.
- Round-trip guarantee: `base32::decode(&base32::encode(bytes)) == bytes`.
- **Input validation.** `verify*` requires exactly `digits` ASCII decimal digits after trimming whitespace; non-ASCII digits and wrong lengths return `false`. Base32 decoding rejects misplaced padding, bad padding length and non-zero trailing bits.
- **Drift window.** `Totp::verify_at` compares counters from `counter.saturating_sub(drift)` through `counter.saturating_add(drift)` (the lower bound never underflows). Every window is checked even after a match. Bound caller-supplied `drift` values because large drift ranges do more work linearly.
- **Allowed empty fields.** Empty secrets, account names and issuer values are accepted; an empty issuer produces `otpauth://totp/:...?...&issuer=`. Non-ASCII label and issuer text is percent-encoded as UTF-8.

## Divergences and limits

- The Ruby gem returns `[]` for invalid Base32 in some paths; this crate
  returns `RotpError::InvalidBase32`.
- No QR code rendering (use `provisioning_uri` with a QR crate).
- No random secret helper (`Base32.random`); supply your own RNG bytes.
- Secrets are not zeroized in memory.
- `provisioning_uri` includes `algorithm`, `digits` and `period` even when they
  are the defaults (explicit and unambiguous; the gem omits some defaults).

## Tests

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

Covers RFC 4648 Base32 vectors and padding/trailing-bit errors, RFC 4226 HOTP
counters 0-9, RFC 6238 TOTP vectors for SHA-1/SHA-256/SHA-512, drift window
edges at counter zero, builder validation and getters, algorithm display,
non-ASCII digit rejection, wrong-length codes, constant-time verify edge cases,
provisioning URI escaping and Unicode/empty fields, and all error messages.

## License

MIT. See [LICENSE](LICENSE).
