use rotp::base32;
use rotp::{Algorithm, Hotp, RotpError, Totp};

const RFC_SECRET: &[u8] = b"12345678901234567890";
const RFC_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

#[test]
fn base32_rfc4648_encode_vectors() {
    assert_eq!(base32::encode(b""), "");
    assert_eq!(base32::encode(b"f"), "MY======");
    assert_eq!(base32::encode(b"fo"), "MZXQ====");
    assert_eq!(base32::encode(b"foo"), "MZXW6===");
    assert_eq!(base32::encode(b"foob"), "MZXW6YQ=");
    assert_eq!(base32::encode(b"fooba"), "MZXW6YTB");
    assert_eq!(base32::encode(b"foobar"), "MZXW6YTBOI======");
}

#[test]
fn base32_decode_rfc4648_vectors() {
    assert_eq!(base32::decode("").unwrap(), b"");
    assert_eq!(base32::decode("MY======").unwrap(), b"f");
    assert_eq!(base32::decode("MZXQ====").unwrap(), b"fo");
    assert_eq!(base32::decode("MZXW6===").unwrap(), b"foo");
    assert_eq!(base32::decode("MZXW6YQ=").unwrap(), b"foob");
    assert_eq!(base32::decode("MZXW6YTB").unwrap(), b"fooba");
    assert_eq!(base32::decode("MZXW6YTBOI======").unwrap(), b"foobar");
}

#[test]
fn base32_decode_is_case_insensitive_and_ignores_whitespace() {
    assert_eq!(
        base32::decode("mzxw6ytboi").unwrap(),
        b"foobar",
        "lowercase without padding"
    );
    assert_eq!(
        base32::decode("  MZXW 6YTB OI====== \n").unwrap(),
        b"foobar"
    );
    assert_eq!(
        base32::decode(RFC_SECRET_B32).unwrap(),
        RFC_SECRET,
        "RFC 6238 secret round trip"
    );
}

#[test]
fn base32_rejects_invalid_input() {
    assert_eq!(base32::decode("MZXW6===").unwrap(), b"foo");
    assert_eq!(base32::decode("MZXW6YQ").unwrap(), b"foob");
    for bad in [
        "A",        // impossible unpadded length (mod 8 == 1)
        "ABC",      // impossible unpadded length (mod 8 == 3)
        "MZXW6=",   // length 6 is not a multiple of 8 with padding
        "MZ======", // non-zero trailing bits (Z = 25 -> 11001)
        "M=ZXW6==", // '=' before the end
        "1ABC",     // digit 1 is not in the Base32 alphabet
        "ABC!",     // invalid character
    ] {
        assert_eq!(
            base32::decode(bad),
            Err(RotpError::InvalidBase32),
            "{bad:?} should be rejected"
        );
    }
}

#[test]
fn base32_round_trips_arbitrary_bytes() {
    for len in 0..=40usize {
        let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        let encoded = base32::encode(&bytes);
        assert_eq!(encoded.len() % 8, 0);
        assert_eq!(base32::decode(&encoded).unwrap(), bytes);
        let unpadded = encoded.trim_end_matches('=');
        assert_eq!(base32::decode(unpadded).unwrap(), bytes);
    }
}

#[test]
fn hotp_rfc4226_vectors() {
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    let hotp = Hotp::new(RFC_SECRET);
    for (counter, code) in expected.iter().enumerate() {
        let generated = hotp.generate(counter as u64);
        assert_eq!(&generated, code, "counter {counter}");
        assert!(
            hotp.verify(code, counter as u64),
            "verify counter {counter}"
        );
    }
    assert_eq!(hotp.digits(), 6);
    assert_eq!(hotp.algorithm(), Algorithm::Sha1);
}

#[test]
fn hotp_same_secret_from_base32() {
    let hotp = Hotp::from_base32(RFC_SECRET_B32).unwrap();
    for (counter, code) in ["755224", "287082", "359152"].iter().enumerate() {
        assert_eq!(hotp.generate(counter as u64), *code);
    }
}

#[test]
fn totp_rfc6238_sha1_vectors() {
    let vectors = [
        (59u64, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ];
    let totp = Totp::builder(RFC_SECRET)
        .digits(8)
        .algorithm(Algorithm::Sha1)
        .build()
        .unwrap();
    for (time, expected) in vectors {
        assert_eq!(totp.generate_at(time), expected, "time {time}");
        assert!(totp.verify_at(expected, time, 0), "verify time {time}");
    }
}

#[test]
fn totp_rfc6238_sha256_vectors() {
    let secret = b"12345678901234567890123456789012";
    let vectors = [
        (59u64, "46119246"),
        (1111111109, "68084774"),
        (1111111111, "67062674"),
        (1234567890, "91819424"),
        (2000000000, "90698825"),
        (20000000000, "77737706"),
    ];
    let totp = Totp::builder(secret)
        .digits(8)
        .algorithm(Algorithm::Sha256)
        .build()
        .unwrap();
    for (time, expected) in vectors {
        assert_eq!(totp.generate_at(time), expected, "time {time}");
        assert!(totp.verify_at(expected, time, 0), "verify time {time}");
    }
}

#[test]
fn totp_rfc6238_sha512_vectors() {
    let secret = b"1234567890123456789012345678901234567890123456789012345678901234";
    let vectors = [
        (59u64, "90693936"),
        (1111111109, "25091201"),
        (1111111111, "99943326"),
        (1234567890, "93441116"),
        (2000000000, "38618901"),
        (20000000000, "47863826"),
    ];
    let totp = Totp::builder(secret)
        .digits(8)
        .algorithm(Algorithm::Sha512)
        .build()
        .unwrap();
    for (time, expected) in vectors {
        assert_eq!(totp.generate_at(time), expected, "time {time}");
        assert!(totp.verify_at(expected, time, 0), "verify time {time}");
    }
}

#[test]
fn totp_defaults_and_six_digit_vector() {
    let totp = Totp::new(RFC_SECRET);
    assert_eq!(totp.digits(), 6);
    assert_eq!(totp.period(), 30);
    assert_eq!(totp.algorithm(), Algorithm::Sha1);
    // Same time step as RFC 4226 counter 1 -> 94287082 mod 10^6.
    assert_eq!(totp.generate_at(59), "287082");
    assert_eq!(totp.generate_at(60), "359152"); // counter 2
    assert_eq!(totp.generate_at(89), "359152"); // still counter 2
    assert_eq!(totp.generate_at(90), "969429"); // counter 3
}

#[test]
fn totp_from_base32_matches_new() {
    let from_b32 = Totp::from_base32(RFC_SECRET_B32).unwrap();
    let from_bytes = Totp::new(RFC_SECRET);
    assert_eq!(
        from_b32.generate_at(1234567890),
        from_bytes.generate_at(1234567890)
    );
    assert_eq!(from_b32.generate_at(1234567890), "005924");
    assert_eq!(
        Totp::from_base32("not base32!").unwrap_err(),
        RotpError::InvalidBase32
    );
}

#[test]
fn totp_seven_digit_codes_are_zero_padded() {
    let totp = Totp::builder(RFC_SECRET).digits(7).build().unwrap();
    // 94287082 mod 10^7 = 4287082 -> "4287082"
    assert_eq!(totp.generate_at(59), "4287082");
    assert_eq!(totp.generate_at(59).len(), 7);
    assert!(totp.verify_at("4287082", 59, 0));
    assert!(!totp.verify_at("428708", 59, 0));
}

#[test]
fn verify_trims_whitespace_and_requires_exact_digits() {
    let hotp = Hotp::new(RFC_SECRET);
    assert!(hotp.verify(" 755224 ", 0));
    assert!(hotp.verify("\t755224\n", 0));
    assert!(!hotp.verify("75522", 0), "too short");
    assert!(!hotp.verify("7552240", 0), "too long");
    assert!(!hotp.verify("75522a", 0), "non-digit");
    assert!(!hotp.verify("", 0));
    assert!(!hotp.verify("287082", 0), "code from the wrong counter");
    assert!(hotp.verify("287082", 1));
}

#[test]
fn totp_drift_window() {
    let totp = Totp::new(RFC_SECRET);
    // t = 0 -> counter 0 -> 755224; counter 2 -> 359152.
    assert_eq!(totp.generate_at(0), "755224");
    assert_eq!(totp.generate_at(60), "359152");

    assert!(
        totp.verify_at("359152", 0, 2),
        "two steps ahead within drift"
    );
    assert!(!totp.verify_at("359152", 0, 1), "outside drift");
    assert!(
        totp.verify_at("755224", 60, 2),
        "two steps behind within drift"
    );
    assert!(!totp.verify_at("755224", 60, 1));
    assert!(
        totp.verify_at("755224", 0, 10),
        "saturating_sub at counter 0"
    );
    assert!(totp.verify_at("287082", 59, 0), "normal window");
    assert!(!totp.verify_at("287083", 59, 3), "wrong code never matches");
}

#[test]
fn totp_custom_period() {
    let totp = Totp::builder(RFC_SECRET).period(60).build().unwrap();
    assert_eq!(totp.period(), 60);
    // counter = 120 / 60 = 2 -> 359152; t = 119 -> counter 1 -> 287082.
    assert_eq!(totp.generate_at(120), "359152");
    assert_eq!(totp.generate_at(119), "287082");
}

#[test]
fn builders_validate_options() {
    assert_eq!(
        Totp::builder(RFC_SECRET).digits(5).build().unwrap_err(),
        RotpError::InvalidDigits(5)
    );
    assert_eq!(
        Totp::builder(RFC_SECRET).digits(9).build().unwrap_err(),
        RotpError::InvalidDigits(9)
    );
    assert_eq!(
        Totp::builder(RFC_SECRET).period(0).build().unwrap_err(),
        RotpError::InvalidPeriod
    );
    assert_eq!(
        Hotp::builder(RFC_SECRET).digits(4).build().unwrap_err(),
        RotpError::InvalidDigits(4)
    );
    let totp = Totp::builder(RFC_SECRET)
        .digits(8)
        .period(30)
        .algorithm(Algorithm::Sha512)
        .build()
        .unwrap();
    assert_eq!(totp.algorithm(), Algorithm::Sha512);
    assert_eq!(totp.algorithm().as_str(), "SHA512");
    assert_eq!(Algorithm::default(), Algorithm::Sha1);
    assert_eq!(Algorithm::Sha256.to_string(), "SHA256");
    let hotp = Hotp::builder(RFC_SECRET).digits(7).build().unwrap();
    assert_eq!(hotp.digits(), 7);
}

#[test]
fn provisioning_uri_defaults() {
    let totp = Totp::from_base32(RFC_SECRET_B32).unwrap();
    let uri = totp.provisioning_uri("alice@example.com", "Acme");
    assert_eq!(
        uri,
        "otpauth://totp/Acme:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme&algorithm=SHA1&digits=6&period=30"
    );
}

#[test]
fn provisioning_uri_custom_and_escaped() {
    let totp = Totp::builder(RFC_SECRET)
        .digits(8)
        .period(60)
        .algorithm(Algorithm::Sha256)
        .build()
        .unwrap();
    let uri = totp.provisioning_uri("a b/c?d&e=f#g", "Acme, Inc.");
    assert_eq!(
        uri,
        "otpauth://totp/Acme%2C%20Inc.:a%20b%2Fc%3Fd%26e%3Df%23g?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme%2C%20Inc.&algorithm=SHA256&digits=8&period=60"
    );
    assert!(uri.starts_with("otpauth://totp/"));
    assert!(!uri.contains("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ="));
}

#[test]
fn provisioning_uri_strips_base32_padding_from_secret() {
    let totp = Totp::from_base32("MZXW6YTBOI======").unwrap();
    let uri = totp.provisioning_uri("bob", "Example");
    assert!(uri.contains("secret=MZXW6YTBOI&"), "uri was {uri}");
    assert!(!uri.contains("secret=MZXW6YTBOI======"));
}

#[test]
fn error_display_strings() {
    assert_eq!(
        RotpError::InvalidBase32.to_string(),
        "invalid base32 secret"
    );
    assert_eq!(
        RotpError::InvalidDigits(9).to_string(),
        "invalid digit count 9: expected 6, 7 or 8"
    );
    assert_eq!(
        RotpError::InvalidPeriod.to_string(),
        "invalid period: must be at least 1 second"
    );
}

#[test]
fn getters_and_algorithm_display() {
    let totp = Totp::builder(RFC_SECRET)
        .digits(8)
        .period(45)
        .algorithm(Algorithm::Sha512)
        .build()
        .unwrap();
    assert_eq!(totp.digits(), 8);
    assert_eq!(totp.period(), 45);
    assert_eq!(totp.algorithm(), Algorithm::Sha512);
    let hotp = Hotp::builder(RFC_SECRET)
        .digits(7)
        .algorithm(Algorithm::Sha256)
        .build()
        .unwrap();
    assert_eq!(hotp.digits(), 7);
    assert_eq!(hotp.algorithm(), Algorithm::Sha256);
    assert_eq!(Algorithm::Sha1.as_str(), "SHA1");
    assert_eq!(Algorithm::Sha256.as_str(), "SHA256");
    assert_eq!(Algorithm::Sha512.as_str(), "SHA512");
    assert_eq!(Algorithm::Sha1.to_string(), "SHA1");
    assert_eq!(Algorithm::Sha512.to_string(), "SHA512");
}

#[test]
fn verify_rejects_non_ascii_digits_and_wrong_lengths() {
    let totp = Totp::new(RFC_SECRET);
    let code = totp.generate_at(59);
    assert_eq!(code, "287082");
    assert!(!totp.verify_at("２８７０８２", 59, 0));
    assert!(!totp.verify_at("٢٨٧٠٨٢", 59, 0));
    assert!(!totp.verify_at("", 59, 0));
    assert!(!totp.verify_at(&code[..5], 59, 0));
    assert!(!totp.verify_at(&format!("{code}0"), 59, 0));
    assert!(totp.verify_at(&format!("  {code}\t"), 59, 0));
}

#[test]
fn drift_at_counter_zero_checks_forward_steps_without_underflow() {
    let totp = Totp::builder(RFC_SECRET).period(1).build().unwrap();
    let code0 = totp.generate_at(0);
    let code5 = totp.generate_at(5);
    let code6 = totp.generate_at(6);
    assert!(totp.verify_at(&code0, 0, 0));
    assert!(totp.verify_at(&code5, 0, 5));
    assert!(!totp.verify_at(&code6, 0, 5));
}

#[test]
fn base32_rejects_bad_padding_and_nonzero_trailing_bits() {
    for bad in [
        "MZXW6==",
        "MZXW6=====",
        "MZ=XW6==",
        "A=======",
        "========",
        "AB======",
    ] {
        assert_eq!(base32::decode(bad), Err(RotpError::InvalidBase32), "{bad}");
    }
    assert_eq!(base32::decode("MZXW6YQ").unwrap(), b"foob".to_vec());
}

#[test]
fn provisioning_uri_encodes_unicode_and_empty_fields() {
    let totp = Totp::from_base32(RFC_SECRET_B32).unwrap();
    let uri = totp.provisioning_uri("josé@example.test", "例");
    assert!(
        uri.starts_with("otpauth://totp/%E4%BE%8B:jos%C3%A9@example.test?secret="),
        "uri was {uri}"
    );
    assert!(
        uri.ends_with("&issuer=%E4%BE%8B&algorithm=SHA1&digits=6&period=30"),
        "uri was {uri}"
    );
    let empty = totp.provisioning_uri("", "");
    assert!(
        empty.starts_with("otpauth://totp/:?secret="),
        "uri was {empty}"
    );
    assert!(empty.contains("&issuer=&algorithm=SHA1&digits=6&period=30"));
}
