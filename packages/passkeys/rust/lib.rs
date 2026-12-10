use async_trait::async_trait;
use passkey::{
    authenticator::{
        Authenticator, CredentialStore, DiscoverabilitySupport, StoreInfo, UiHint, UserCheck,
        UserValidationMethod,
    },
    client::{Client, DefaultClientData},
    crypto::{
        coset::{CborSerializable, CoseKey},
        iana,
        rust_crypto::RustCryptoBackend,
    },
    types::{
        Passkey,
        ctap2::{self, Ctap2Error, StatusCode},
        encoding, webauthn,
    },
};
use serde::{Deserialize, Serialize};
use url::Url;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;
#[cfg(target_arch = "wasm32")]
type EngineError = JsValue;
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub struct EngineError(String);
#[cfg(not(target_arch = "wasm32"))]
impl EngineError {
    fn from_str(value: &str) -> Self {
        Self(value.to_owned())
    }
}
#[cfg(not(target_arch = "wasm32"))]
pub mod native;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredPasskey {
    key: Vec<u8>,
    credential_id: Vec<u8>,
    rp_id: String,
    user_handle: Option<Vec<u8>>,
    username: Option<String>,
    user_display_name: Option<String>,
}
impl StoredPasskey {
    fn from_passkey(value: &Passkey) -> Result<Self, EngineError> {
        Ok(Self {
            key: value.key.clone().to_vec().map_err(|_| invalid())?,
            credential_id: value.credential_id.to_vec(),
            rp_id: value.rp_id.clone(),
            user_handle: value.user_handle.as_ref().map(|v| v.to_vec()),
            username: value.username.clone(),
            user_display_name: value.user_display_name.clone(),
        })
    }
    fn passkey(&self) -> Result<Passkey, EngineError> {
        Ok(Passkey {
            key: CoseKey::from_slice(&self.key).map_err(|_| invalid())?,
            credential_id: self.credential_id.clone().into(),
            rp_id: self.rp_id.clone(),
            user_handle: self.user_handle.clone().map(Into::into),
            username: self.username.clone(),
            user_display_name: self.user_display_name.clone(),
            counter: None,
            extensions: Default::default(),
        })
    }
}
#[derive(Default)]
struct VaultStore(Vec<Passkey>);
#[async_trait]
impl CredentialStore for VaultStore {
    type PasskeyItem = Passkey;
    async fn find_credentials(
        &self,
        ids: Option<&[webauthn::PublicKeyCredentialDescriptor]>,
        rp_id: &str,
        user_handle: Option<&[u8]>,
    ) -> Result<Vec<Passkey>, StatusCode> {
        let values: Vec<_> = self
            .0
            .iter()
            .filter(|p| {
                p.rp_id == rp_id
                    && ids.is_none_or(|ids| ids.iter().any(|id| id.id == p.credential_id))
                    && user_handle.is_none_or(|handle| {
                        p.user_handle.as_ref().is_some_and(|h| &h[..] == handle)
                    })
            })
            .cloned()
            .collect();
        if values.is_empty() {
            Err(Ctap2Error::NoCredentials.into())
        } else {
            Ok(values)
        }
    }
    async fn save_credential(
        &mut self,
        cred: Passkey,
        _user: ctap2::make_credential::PublicKeyCredentialUserEntity,
        _rp: ctap2::make_credential::PublicKeyCredentialRpEntity,
        _options: ctap2::make_credential::Options,
    ) -> Result<(), StatusCode> {
        self.0.push(cred);
        Ok(())
    }
    async fn update_credential(&mut self, _cred: &Passkey) -> Result<(), StatusCode> {
        Ok(())
    }
    async fn get_info(&self) -> StoreInfo {
        StoreInfo {
            discoverability: DiscoverabilitySupport::ForcedDiscoverable,
        }
    }
}
// Only invoked after the host has freshly authenticated the user and obtained explicit approval.
struct ApprovedUser;
#[async_trait]
impl UserValidationMethod for ApprovedUser {
    type PasskeyItem = Passkey;
    async fn check_user<'a>(
        &self,
        hint: UiHint<'a, Passkey>,
        _presence: bool,
        _verification: bool,
    ) -> Result<UserCheck, Ctap2Error> {
        if matches!(hint, UiHint::InformExcludedCredentialFound(_)) {
            return Err(Ctap2Error::CredentialExcluded);
        }
        Ok(UserCheck {
            presence: true,
            verification: true,
        })
    }
    fn is_presence_enabled(&self) -> bool {
        true
    }
    fn is_verification_enabled(&self) -> Option<bool> {
        Some(true)
    }
}
fn invalid() -> EngineError {
    EngineError::from_str("Invalid or unsupported passkey data.")
}
fn origin(value: &str) -> Result<Url, EngineError> {
    let url = Url::parse(value).map_err(|_| invalid())?;
    if url.as_str().trim_end_matches('/') != url.origin().ascii_serialization() {
        return Err(invalid());
    }
    Ok(url)
}
fn authenticator(
    store: VaultStore,
) -> Result<Authenticator<VaultStore, ApprovedUser, RustCryptoBackend>, EngineError> {
    let mut auth = Authenticator::new(
        ctap2::Aaguid::new_empty(),
        store,
        ApprovedUser,
        RustCryptoBackend,
    )
    .transports(vec![webauthn::AuthenticatorTransport::Internal]);
    auth.set_make_credentials_with_signature_counter(false);
    auth.set_algorithms(&[iana::Algorithm::ES256])
        .map_err(|_| invalid())?;
    Ok(auth)
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub async fn create_passkey(
    origin_value: &str,
    options: &str,
    existing: &str,
) -> Result<String, EngineError> {
    let origin = origin(origin_value)?;
    let request: webauthn::CredentialCreationOptions = serde_json::from_value(serde_json::json!({"publicKey": serde_json::from_str::<serde_json::Value>(options).map_err(|_| invalid())?})).map_err(|_| invalid())?;
    let existing: Vec<StoredPasskey> = serde_json::from_str(existing).map_err(|_| invalid())?;
    let rp_id = validate_rp(origin_value, request.public_key.rp.id.clone()).await?;
    if existing.iter().any(|p| {
        p.rp_id == rp_id
            && request
                .public_key
                .exclude_credentials
                .as_ref()
                .is_some_and(|ids| ids.iter().any(|id| id.id[..] == p.credential_id))
    }) {
        return Err(EngineError::from_str(
            "A passkey excluded by this website already exists.",
        ));
    }
    let store = VaultStore(
        existing
            .iter()
            .map(StoredPasskey::passkey)
            .collect::<Result<_, _>>()?,
    );
    let mut client = Client::new(authenticator(store)?).allows_insecure_localhost(true);
    let credential = client
        .register(&origin, request, DefaultClientData)
        .await
        .map_err(|e| EngineError::from_str(&format!("{e:?}")))?;
    let saved = client
        .authenticator()
        .store()
        .0
        .last()
        .ok_or_else(invalid)?;
    let state =
        serde_json::to_string(&StoredPasskey::from_passkey(saved)?).map_err(|_| invalid())?;
    serde_json::to_string(&serde_json::json!({
        "credential": credential,
        "saved": { "credentialId": encoding::base64url(&saved.credential_id), "rpId": saved.rp_id,
          "userName": saved.username.clone().unwrap_or_default(), "userDisplayName": saved.user_display_name.clone().unwrap_or_default(), "state": state }
    })).map_err(|_| invalid())
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub async fn use_passkey(
    origin_value: &str,
    options: &str,
    state: &str,
) -> Result<String, EngineError> {
    let origin = origin(origin_value)?;
    let request: webauthn::CredentialRequestOptions = serde_json::from_value(serde_json::json!({"publicKey": serde_json::from_str::<serde_json::Value>(options).map_err(|_| invalid())?})).map_err(|_| invalid())?;
    let stored: StoredPasskey = serde_json::from_str(state).map_err(|_| invalid())?;
    let mut client = Client::new(authenticator(VaultStore(vec![stored.passkey()?]))?)
        .allows_insecure_localhost(true);
    let credential = client
        .authenticate(&origin, request, DefaultClientData)
        .await
        .map_err(|e| EngineError::from_str(&format!("{e:?}")))?;
    serde_json::to_string(&credential).map_err(|_| invalid())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub async fn validate_rp(origin_value: &str, rp_id: Option<String>) -> Result<String, EngineError> {
    let url = origin(origin_value)?;
    let verifier = passkey::client::RpIdVerifier::new(public_suffix::DEFAULT_PROVIDER, None::<()>)
        .allows_insecure_localhost(true);
    verifier
        .assert_domain(
            &passkey::client::Origin::Web(std::borrow::Cow::Borrowed(&url)),
            rp_id.as_deref(),
        )
        .await
        .map(str::to_owned)
        .map_err(|e| EngineError::from_str(&format!("{e:?}")))
}
