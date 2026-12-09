use quickrelay_auth::{
    ephemeral_password, long_term_key_md5, static_allocation_key, AuthConfig, AuthError,
    CredentialKind, CredentialProvider, StaticCredentialStore,
};
use quickrelay_protocol::attribute::Attribute;
use quickrelay_protocol::integrity::IntegrityAlgorithm;
use quickrelay_protocol::message::build_response;
use quickrelay_protocol::TransactionId;

fn build_signed_allocate(username: &str, realm: &str, nonce: &str, key: &[u8]) -> Vec<u8> {
    let txid = TransactionId::from_bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    let attrs = vec![
        Attribute::Username(username.to_owned()),
        Attribute::Realm(realm.to_owned()),
        Attribute::Nonce(nonce.to_owned()),
    ];
    build_response(
        0x0003, // Allocate Request
        &txid,
        &attrs,
        Some((key, IntegrityAlgorithm::Sha1)),
        false,
    )
    .expect("build wire")
}

#[test]
fn long_term_auth_positive_and_negative() {
    let store = StaticCredentialStore::new(AuthConfig {
        realm: "quickrelay.local".into(),
        instance_id: "relay-1".into(),
        ..AuthConfig::default()
    });
    store.add_static_user("alice", "s3cr3t");

    let nonce = store.issue_nonce(1000);
    let good_key = long_term_key_md5("alice", "quickrelay.local", "s3cr3t");
    let wire = build_signed_allocate("alice", "quickrelay.local", &nonce, &good_key);

    let ctx = store
        .authenticate_request(
            &wire,
            Some("alice"),
            Some("quickrelay.local"),
            Some(&nonce),
            IntegrityAlgorithm::Sha1,
            1005,
        )
        .expect("valid long-term auth");
    assert_eq!(ctx.kind, CredentialKind::LongTerm);

    let bad_key = long_term_key_md5("alice", "quickrelay.local", "wrong");
    let bad_wire = build_signed_allocate("alice", "quickrelay.local", &nonce, &bad_key);
    let err = store
        .authenticate_request(
            &bad_wire,
            Some("alice"),
            Some("quickrelay.local"),
            Some(&nonce),
            IntegrityAlgorithm::Sha1,
            1005,
        )
        .unwrap_err();
    assert_eq!(err.stun_error_code(), 401);
}

#[test]
fn ephemeral_auth_positive_and_expired() {
    let secret = b"shared-turn-secret";
    let store = StaticCredentialStore::new(AuthConfig {
        realm: "quickrelay.local".into(),
        instance_id: "relay-1".into(),
        ephemeral_secret: Some(secret.to_vec()),
        ..AuthConfig::default()
    });

    let username = "2000:bob";
    let pw = ephemeral_password(username, secret);
    let key = long_term_key_md5(username, "quickrelay.local", &pw);
    let nonce = store.issue_nonce(1500);
    let wire = build_signed_allocate(username, "quickrelay.local", &nonce, &key);

    let ctx = store
        .authenticate_request(
            &wire,
            Some(username),
            Some("quickrelay.local"),
            Some(&nonce),
            IntegrityAlgorithm::Sha1,
            1501,
        )
        .expect("valid ephemeral auth");
    assert_eq!(ctx.kind, CredentialKind::Ephemeral { expires_at: 2000 });

    // After expiry (2001 > 2000) -> 401 ExpiredCredential
    let nonce2 = store.issue_nonce(2001);
    let wire2 = build_signed_allocate(username, "quickrelay.local", &nonce2, &key);
    let err = store
        .authenticate_request(
            &wire2,
            Some(username),
            Some("quickrelay.local"),
            Some(&nonce2),
            IntegrityAlgorithm::Sha1,
            2001,
        )
        .unwrap_err();
    assert_eq!(err, AuthError::ExpiredCredential);
    assert_eq!(err.stun_error_code(), 401);
}

#[test]
fn static_key_and_replay_and_cross_instance() {
    let secret = b"static-alloc-secret";
    let store_a = StaticCredentialStore::new(AuthConfig {
        realm: "quickrelay.local".into(),
        instance_id: "relay-a".into(),
        static_allocation_secret: Some(secret.to_vec()),
        strict_single_use_nonce: true,
        ..AuthConfig::default()
    });
    let store_b = StaticCredentialStore::new(AuthConfig {
        realm: "quickrelay.local".into(),
        instance_id: "relay-b".into(),
        static_allocation_secret: Some(secret.to_vec()),
        ..AuthConfig::default()
    });

    let key = static_allocation_key("carol", "quickrelay.local", secret);
    let nonce_a = store_a.issue_nonce(3000);
    let wire = build_signed_allocate("carol", "quickrelay.local", &nonce_a, &key);

    // First use on instance A succeeds.
    let ctx = store_a
        .authenticate_request(
            &wire,
            Some("carol"),
            Some("quickrelay.local"),
            Some(&nonce_a),
            IntegrityAlgorithm::Sha1,
            3001,
        )
        .expect("static key ok");
    assert_eq!(ctx.kind, CredentialKind::StaticKey);

    // Replay on instance A -> 438 Stale Nonce.
    let replay_err = store_a
        .authenticate_request(
            &wire,
            Some("carol"),
            Some("quickrelay.local"),
            Some(&nonce_a),
            IntegrityAlgorithm::Sha1,
            3002,
        )
        .unwrap_err();
    assert_eq!(replay_err.stun_error_code(), 438);

    // Cross-instance use on instance B -> 438 Stale Nonce.
    let cross_err = store_b
        .authenticate_request(
            &wire,
            Some("carol"),
            Some("quickrelay.local"),
            Some(&nonce_a),
            IntegrityAlgorithm::Sha1,
            3002,
        )
        .unwrap_err();
    assert_eq!(cross_err.stun_error_code(), 438);
}
