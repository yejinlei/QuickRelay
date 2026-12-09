//! `CredentialProvider` trait (frozen contract for `quickrelay-core`) and
//! `StaticCredentialStore` implementation.

use std::collections::HashMap;
use std::sync::RwLock;

use quickrelay_protocol::integrity::{self, IntegrityAlgorithm};

use crate::error::AuthError;
use crate::key::{
    ephemeral_password, long_term_key_md5, long_term_key_sha256, parse_ephemeral_expiry,
    static_allocation_key,
};
use crate::nonce::{NonceManager, DEFAULT_NONCE_TTL_SECS};

/// Provenance of an authenticated request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialKind {
    /// Static long-term user (`user:password`).
    LongTerm,
    /// Time-limited HMAC-SHA1 credential (`<expiry>:<user>` + `static-auth-secret`).
    Ephemeral { expires_at: u64 },
    /// Static allocation key (RFC 6061).
    StaticKey,
    /// Temporary runtime credential added via Stage 4 REST API.
    RuntimeTemp { expires_at: Option<u64> },
}

/// Authenticated identity returned by [`CredentialProvider::authenticate_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    pub username: String,
    pub realm: String,
    pub kind: CredentialKind,
    pub algorithm: IntegrityAlgorithm,
    /// The derived key used to sign the STUN/TURN response.
    pub response_key: Vec<u8>,
}

/// Authentication provider contract consumed by `quickrelay-core` and `quickrelay-server`.
pub trait CredentialProvider: Send + Sync {
    fn realm(&self) -> &str;
    fn instance_id(&self) -> &str;
    fn auth_namespace(&self) -> &str;

    /// Issue a fresh nonce bound to this instance.
    fn issue_nonce(&self, now_secs: u64) -> String;

    /// Verify a client-supplied nonce.
    fn verify_nonce(&self, nonce: &str, now_secs: u64) -> Result<(), AuthError>;

    /// Look up or derive the integrity key for `(username, realm, algorithm)`.
    fn lookup_key(
        &self,
        username: &str,
        realm: &str,
        algorithm: IntegrityAlgorithm,
        now_secs: u64,
    ) -> Result<(Vec<u8>, CredentialKind), AuthError>;

    /// Authenticate a raw STUN/TURN datagram carrying USERNAME, REALM, NONCE, and
    /// MESSAGE-INTEGRITY / MESSAGE-INTEGRITY-SHA256.
    fn authenticate_request(
        &self,
        datagram: &[u8],
        username: Option<&str>,
        realm: Option<&str>,
        nonce: Option<&str>,
        algorithm: IntegrityAlgorithm,
        now_secs: u64,
    ) -> Result<AuthContext, AuthError> {
        let username = username.ok_or(AuthError::MissingCredentials("USERNAME"))?;
        let realm = realm.ok_or(AuthError::MissingCredentials("REALM"))?;
        let nonce = nonce.ok_or(AuthError::MissingCredentials("NONCE"))?;

        if realm != self.realm() {
            return Err(AuthError::RealmMismatch);
        }
        self.verify_nonce(nonce, now_secs)?;

        let (key, kind) = self.lookup_key(username, realm, algorithm, now_secs)?;
        let loc = integrity::attribute_offset(datagram)
            .ok_or(AuthError::MissingCredentials("MESSAGE-INTEGRITY"))?;
        integrity::verify(datagram, loc.off, algorithm, &key)
            .map_err(|_| AuthError::InvalidCredentials("MESSAGE-INTEGRITY mismatch"))?;

        Ok(AuthContext {
            username: username.to_owned(),
            realm: realm.to_owned(),
            kind,
            algorithm,
            response_key: key,
        })
    }
}

/// Configuration for [`StaticCredentialStore`].
#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub realm: String,
    pub instance_id: String,
    pub auth_namespace: String,
    pub nonce_salt: Vec<u8>,
    pub nonce_ttl_secs: u64,
    /// Optional shared secret for WebRTC ephemeral credentials (`use-auth-secret`).
    pub ephemeral_secret: Option<Vec<u8>>,
    /// Optional static allocation secret (RFC 6061).
    pub static_allocation_secret: Option<Vec<u8>>,
    /// If true, each nonce can only be used once (strict anti-replay).
    pub strict_single_use_nonce: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            realm: "quickrelay".to_owned(),
            instance_id: "quickrelay-0".to_owned(),
            auth_namespace: "default".to_owned(),
            nonce_salt: b"quickrelay-default-salt".to_vec(),
            nonce_ttl_secs: DEFAULT_NONCE_TTL_SECS,
            ephemeral_secret: None,
            static_allocation_secret: None,
            strict_single_use_nonce: false,
        }
    }
}

#[derive(Debug, Clone)]
struct TempUser {
    password: String,
    expires_at: Option<u64>,
}

/// In-memory credential store supporting long-term, ephemeral, static-key, and
/// runtime-added temporary credentials.
pub struct StaticCredentialStore {
    config: AuthConfig,
    nonces: NonceManager,
    static_users: RwLock<HashMap<String, String>>,
    temp_users: RwLock<HashMap<String, TempUser>>,
}

impl StaticCredentialStore {
    pub fn new(config: AuthConfig) -> Self {
        let nonces = NonceManager::new(
            config.instance_id.clone(),
            &config.nonce_salt,
            config.nonce_ttl_secs,
        );
        Self {
            config,
            nonces,
            static_users: RwLock::new(HashMap::new()),
            temp_users: RwLock::new(HashMap::new()),
        }
    }

    /// Register a static long-term user (`username -> password`).
    pub fn add_static_user(&self, username: impl Into<String>, password: impl Into<String>) {
        self.static_users
            .write()
            .unwrap()
            .insert(username.into(), password.into());
    }

    /// Add a temporary runtime credential (used by Stage 4 REST API).
    pub fn add_temp_user(
        &self,
        username: impl Into<String>,
        password: impl Into<String>,
        expires_at: Option<u64>,
    ) {
        self.temp_users.write().unwrap().insert(
            username.into(),
            TempUser {
                password: password.into(),
                expires_at,
            },
        );
    }

    fn derive_long_term(&self, username: &str, realm: &str, password: &str, alg: IntegrityAlgorithm) -> Vec<u8> {
        match alg {
            IntegrityAlgorithm::Sha1 => long_term_key_md5(username, realm, password).to_vec(),
            IntegrityAlgorithm::Sha256 => long_term_key_sha256(username, realm, password).to_vec(),
        }
    }
}

impl CredentialProvider for StaticCredentialStore {
    fn realm(&self) -> &str {
        &self.config.realm
    }

    fn instance_id(&self) -> &str {
        &self.config.instance_id
    }

    fn auth_namespace(&self) -> &str {
        &self.config.auth_namespace
    }

    fn issue_nonce(&self, now_secs: u64) -> String {
        self.nonces.issue(now_secs)
    }

    fn verify_nonce(&self, nonce: &str, now_secs: u64) -> Result<(), AuthError> {
        if self.config.strict_single_use_nonce {
            self.nonces.verify_and_consume(nonce, now_secs)
        } else {
            self.nonces.verify(nonce, now_secs)
        }
    }

    fn lookup_key(
        &self,
        username: &str,
        realm: &str,
        algorithm: IntegrityAlgorithm,
        now_secs: u64,
    ) -> Result<(Vec<u8>, CredentialKind), AuthError> {
        // 1. Runtime temporary credentials
        if let Some(temp) = self.temp_users.read().unwrap().get(username).cloned() {
            if let Some(exp) = temp.expires_at {
                if exp < now_secs {
                    return Err(AuthError::ExpiredCredential);
                }
            }
            let key = self.derive_long_term(username, realm, &temp.password, algorithm);
            return Ok((
                key,
                CredentialKind::RuntimeTemp {
                    expires_at: temp.expires_at,
                },
            ));
        }

        // 2. Static long-term users
        if let Some(password) = self.static_users.read().unwrap().get(username).cloned() {
            let key = self.derive_long_term(username, realm, &password, algorithm);
            return Ok((key, CredentialKind::LongTerm));
        }

        // 3. Ephemeral credentials (`<expiry>:<user>` + `ephemeral_secret`)
        if let Some(secret) = &self.config.ephemeral_secret {
            if let Ok(expires_at) = parse_ephemeral_expiry(username, now_secs) {
                let password = ephemeral_password(username, secret);
                let key = self.derive_long_term(username, realm, &password, algorithm);
                return Ok((key, CredentialKind::Ephemeral { expires_at }));
            } else if username
                .split(':')
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .is_some()
            {
                return Err(AuthError::ExpiredCredential);
            }
        }

        // 4. Static allocation key (RFC 6061)
        if let Some(secret) = &self.config.static_allocation_secret {
            let key = static_allocation_key(username, realm, secret).to_vec();
            return Ok((key, CredentialKind::StaticKey));
        }

        Err(AuthError::InvalidCredentials("unknown user"))
    }
}
