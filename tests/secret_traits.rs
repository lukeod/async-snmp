//! Collection keys for outbound configuration and trait boundaries for inbound roles.

use std::hash::Hash;

use async_snmp::{
    Auth, AuthProtocol, Community, CommunityResponsePolicy, CommunityVersion, PrivProtocol,
    SecurityLevel, UsmConfig, UsmUser,
};
use static_assertions::{assert_impl_all, assert_not_impl_any};

assert_impl_all!(Community: PartialEq, Eq, PartialOrd, Ord, Hash);
assert_impl_all!(Auth: PartialEq, Eq, PartialOrd, Ord, Hash);
assert_impl_all!(UsmConfig: PartialEq, Eq, PartialOrd, Ord, Hash);
assert_not_impl_any!(UsmUser: PartialEq, Eq, PartialOrd, Ord, Hash);

#[cfg(feature = "agent")]
static_assertions::assert_not_impl_any!(async_snmp::SecurityName: PartialEq, Eq, PartialOrd, Ord, Hash);

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
mod keys {
    use super::*;
    use async_snmp::{CryptoBackend, MasterKey, MasterKeys};

    assert_impl_all!(MasterKey: PartialEq, Eq, PartialOrd, Ord, Hash);
    assert_impl_all!(MasterKeys: PartialEq, Eq, PartialOrd, Ord, Hash);
    assert_impl_all!(CryptoBackend: Copy, PartialEq, Eq, PartialOrd, Ord, Hash);

    #[test]
    fn usm_keys_include_credentials_and_selected_backend() {
        fn config(auth: &[u8], privacy: &[u8]) -> UsmConfig {
            UsmConfig::new("user")
                .auth_priv(AuthProtocol::Sha256, auth, PrivProtocol::Aes128, privacy)
                .unwrap()
        }
        let original = config(b"auth-pass", b"priv-pass");
        let explicit = config(b"auth-pass", b"priv-pass")
            .with_crypto_backend(CryptoBackend::default_backend().unwrap())
            .unwrap();
        assert_eq!(original, explicit);
        #[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
        assert_ne!(
            original,
            explicit
                .with_crypto_backend(CryptoBackend::AwsLcFips)
                .unwrap()
        );

        check_maps(|| {
            let keys = MasterKeys::new(AuthProtocol::Sha256, b"auth-pass").unwrap();
            vec![
                config(b"auth-pass", b"priv-pass").into(),
                config(b"auth-past", b"priv-pass").into(),
                config(b"auth-pass", b"priv-past").into(),
                UsmConfig::new("user")
                    .auth(AuthProtocol::Sha256, b"auth-pass")
                    .unwrap()
                    .into(),
                UsmConfig::new("user")
                    .with_master_keys(keys)
                    .unwrap()
                    .into(),
            ]
        });
    }

    #[test]
    fn usm_keys_distinguish_protocols_with_identical_passwords() {
        check_maps(|| {
            let config = |auth, privacy| {
                UsmConfig::new("user")
                    .auth_priv(auth, b"auth-pass", privacy, b"priv-pass")
                    .unwrap()
                    .into()
            };
            vec![
                config(AuthProtocol::Sha256, PrivProtocol::Aes128),
                config(AuthProtocol::Sha512, PrivProtocol::Aes128),
                config(AuthProtocol::Sha256, PrivProtocol::Aes256Blumenthal),
            ]
        });
    }

    #[test]
    fn usm_keys_distinguish_reused_and_separate_privacy_keys_with_identical_bytes() {
        check_maps(|| {
            let keys = MasterKeys::new(AuthProtocol::Sha256, b"auth-pass").unwrap();
            let reused = keys
                .clone()
                .with_privacy_same_password(PrivProtocol::Aes128)
                .unwrap();
            let separate = keys
                .with_privacy(PrivProtocol::Aes128, b"auth-pass")
                .unwrap();
            assert_eq!(reused.priv_master(), separate.priv_master());
            assert_ne!(reused, separate);

            let config = |keys| {
                UsmConfig::new("user")
                    .with_master_keys(keys)
                    .unwrap()
                    .into()
            };
            vec![config(reused), config(separate)]
        });
    }

    #[test]
    fn caller_hasher_receives_no_raw_passwords_or_keys() {
        let config = UsmConfig::new("user")
            .auth_priv(
                AuthProtocol::Sha256,
                b"authentication-secret",
                PrivProtocol::Aes128,
                b"privacy-secret",
            )
            .unwrap();
        check_hasher(&config);
        let key = MasterKey::from_bytes(AuthProtocol::Sha256, [0x55; 32]).unwrap();
        check_hasher(&key);
        assert_ne!(
            key,
            MasterKey::from_bytes(AuthProtocol::Sha256, [0x56; 32]).unwrap()
        );
    }
}

assert_impl_all!(CommunityVersion: Copy, PartialEq, Eq, PartialOrd, Ord, Hash);
assert_impl_all!(AuthProtocol: Copy, PartialEq, Eq, PartialOrd, Ord, Hash);
assert_impl_all!(PrivProtocol: Copy, PartialEq, Eq, PartialOrd, Ord, Hash);
assert_impl_all!(SecurityLevel: Copy, PartialEq, Eq, PartialOrd, Ord, Hash);
assert_impl_all!(CommunityResponsePolicy: Copy, PartialEq, Eq);

#[cfg(feature = "agent")]
static_assertions::assert_impl_all!(async_snmp::SecurityModel: Copy, PartialEq, Eq, Hash);

// Rebuild the keys on a different thread to exercise value semantics and
// ensure a cache can move between Tokio workers.
fn check_maps(build: fn() -> Vec<Auth>) {
    use std::collections::{BTreeMap, HashMap};

    let mut hashed = HashMap::new();
    let mut ordered = BTreeMap::new();
    for (i, auth) in build().into_iter().enumerate() {
        assert!(hashed.insert(auth.clone(), i).is_none());
        assert!(ordered.insert(auth, i).is_none());
    }
    std::thread::spawn(move || {
        for (i, auth) in build().into_iter().enumerate() {
            assert_eq!(hashed.get(&auth), Some(&i));
            assert_eq!(ordered.get(&auth), Some(&i));
        }
    })
    .join()
    .unwrap();
}

fn check_hasher(value: &impl Hash) {
    struct IntegerOnly;
    impl std::hash::Hasher for IntegerOnly {
        fn finish(&self) -> u64 {
            0
        }
        fn write_u64(&mut self, _: u64) {}
        fn write(&mut self, _: &[u8]) {
            panic!("raw credential buffer reached the hasher");
        }
    }
    value.hash(&mut IntegerOnly);
}

#[test]
fn community_and_username_keys_distinguish_versions_and_octets() {
    check_maps(|| {
        vec![
            Auth::v1(b"shared"),
            Auth::v2c(b"shared"),
            Auth::v2c(b"shared\x00\xff"),
            Auth::usm(b"shared"),
            Auth::usm(b"shared\x00\xff"),
        ]
    });
    check_hasher(&Community::from("community-secret"));
}

#[test]
fn community_public_matching_handles_protocol_octets_and_mismatches() {
    let configured = Community::from(&b"private\x00\xff"[..]);

    assert!(configured.matches(b"private\x00\xff"));
    assert!(!configured.matches(b"private\x00\xfe"));
    assert!(!configured.matches(b"private\x00"));
    assert!(!configured.matches(b"private\x00\xff\x00"));
}

#[cfg(feature = "agent")]
#[test]
fn security_name_public_matching_is_variant_aware_and_byte_exact() {
    use async_snmp::SecurityName;
    use bytes::Bytes;

    let community = SecurityName::Community(Community::from(&b"operator\x00\xff"[..]));
    let same_community = SecurityName::Community(Community::from(&b"operator\x00\xff"[..]));
    let other_community = SecurityName::Community(Community::from(&b"operator\x00\xfe"[..]));
    let short_community = SecurityName::Community(Community::from(&b"operator\x00"[..]));
    let same_bytes_usm = SecurityName::Usm(Bytes::from_static(b"operator\x00\xff"));

    assert!(community.matches(&same_community));
    assert!(!community.matches(&other_community));
    assert!(!community.matches(&short_community));
    assert!(!community.matches(&same_bytes_usm));
    assert!(!same_bytes_usm.matches(&community));

    let same_usm = SecurityName::Usm(Bytes::from_static(b"operator\x00\xff"));
    let other_usm = SecurityName::Usm(Bytes::from_static(b"operator\x00\xfe"));
    let long_usm = SecurityName::Usm(Bytes::from_static(b"operator\x00\xff\x00"));
    assert!(same_bytes_usm.matches(&same_usm));
    assert!(!same_bytes_usm.matches(&other_usm));
    assert!(!same_bytes_usm.matches(&long_usm));
}
