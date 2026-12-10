use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use chrono::{SecondsFormat, Utc};
use ed25519_dalek::{Signer, SigningKey};
use futures::executor::block_on;
use rand::{RngCore, rngs::OsRng};
use reqwest::{blocking::Client as HttpClient, redirect::Policy};
use serde_json::{Value, json};
use std::{io::Read, time::Duration};
use zeroize::{Zeroize, Zeroizing};

fn decode(value: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| "Invalid encoded credential data.".into())
}
fn encode(value: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(value)
}
fn engine(error: EngineError) -> String {
    error.0
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SavedPasskey {
    credential_id: String,
    rp_id: String,
    user_name: String,
    user_display_name: String,
    state: String,
}
impl Drop for SavedPasskey {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}
impl SavedPasskey {
    fn stored(&self) -> Result<StoredPasskey, String> {
        if self.state.len() > 20_000 {
            return Err("Invalid passkey state.".into());
        }
        let state: StoredPasskey =
            serde_json::from_str(&self.state).map_err(|_| "Invalid passkey state.")?;
        if state.rp_id != self.rp_id || encode(&state.credential_id) != self.credential_id {
            return Err("Passkey identity does not match its key state.".into());
        }
        Ok(state)
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Create {
    rp_id: String,
    rp_name: String,
    user_name: String,
    user_display_name: String,
    user_handle: String,
    client_data_hash: String,
    algorithms: Vec<i64>,
    excluded_credential_ids: Vec<String>,
    existing: Vec<SavedPasskey>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Get {
    rp_id: String,
    client_data_hash: String,
    allow_credential_ids: Vec<String>,
    state: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegistrationVault {
    id: uuid::Uuid,
    name: String,
    epoch: u32,
    key: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Registration {
    api_url: String,
    account_id: uuid::Uuid,
    sign_key: String,
    sign_private: String,
    vault: RegistrationVault,
    allow_insecure: bool,
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.sign_private.zeroize();
        self.vault.key.zeroize();
    }
}
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
enum Command {
    Create {
        request: Create,
    },
    Get {
        request: Get,
    },
    Publish {
        registration: Registration,
        saved: SavedPasskey,
    },
    ValidateRp {
        origin: String,
        #[serde(rename = "rpId")]
        rp_id: String,
    },
    SavePassword {
        registration: Registration,
        login: Password,
        previous: Option<Value>,
    },
    Metadata {
        state: String,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Password {
    url: String,
    username: String,
    password: String,
}
impl Drop for Password {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}
fn rp(rp_id: &str) -> Result<(), String> {
    if rp_id.is_empty() || rp_id.len() > 253 {
        return Err("Invalid passkey domain.".into());
    }
    let validated = block_on(validate_rp(
        &format!("https://{rp_id}"),
        Some(rp_id.to_owned()),
    ))
    .map_err(engine)?;
    if validated != rp_id {
        return Err("Invalid passkey domain.".into());
    }
    Ok(())
}
fn hash(value: &str) -> Result<Vec<u8>, String> {
    let bytes = decode(value)?;
    if bytes.len() != 32 {
        return Err("Invalid client-data hash.".into());
    }
    Ok(bytes)
}
fn descriptor(id: String) -> Result<webauthn::PublicKeyCredentialDescriptor, String> {
    serde_json::from_value(json!({"id": id, "type": "public-key"}))
        .map_err(|_| "Invalid credential ID.".into())
}
fn create(request: Create) -> Result<Value, String> {
    rp(&request.rp_id)?;
    let user_handle = decode(&request.user_handle)?;
    if user_handle.is_empty()
        || user_handle.len() > 64
        || request.user_name.len() > 200
        || request.user_display_name.len() > 200
        || request.rp_name.len() > 200
        || request.algorithms.len() > 30
        || !request.algorithms.contains(&-7)
        || request.excluded_credential_ids.len() > 100
    {
        return Err("Invalid or unsupported passkey registration.".into());
    }
    let existing = request
        .existing
        .iter()
        .map(SavedPasskey::stored)
        .collect::<Result<Vec<_>, _>>()?;
    if existing.iter().any(|p| {
        p.rp_id == request.rp_id
            && request
                .excluded_credential_ids
                .contains(&encode(&p.credential_id))
    }) {
        return Err("A passkey excluded by this website already exists.".into());
    }
    let mut auth = authenticator(VaultStore(
        existing
            .iter()
            .map(StoredPasskey::passkey)
            .collect::<Result<_, _>>()
            .map_err(engine)?,
    ))
    .map_err(engine)?;
    let response = block_on(auth.make_credential(ctap2::make_credential::Request {
        client_data_hash: hash(&request.client_data_hash)?.into(),
        rp: ctap2::make_credential::PublicKeyCredentialRpEntity { id: request.rp_id, name: Some(request.rp_name) },
        user: serde_json::from_value(json!({"id": request.user_handle, "name": request.user_name, "displayName": request.user_display_name})).map_err(|_| "Invalid passkey user.")?,
        pub_key_cred_params: vec![serde_json::from_value(json!({"type": "public-key", "alg": -7})).map_err(|_| "Invalid algorithm.")?],
        exclude_list: Some(request.excluded_credential_ids.into_iter().map(descriptor).collect::<Result<_, _>>()?),
        extensions: None, options: ctap2::make_credential::Options { rk: true, up: true, uv: true },
        pin_auth: None, pin_protocol: None,
    })).map_err(|_| "The passkey engine rejected this registration.")?;
    let saved = auth
        .store()
        .0
        .last()
        .ok_or("The engine did not save a passkey.")?;
    let stored = StoredPasskey::from_passkey(saved).map_err(engine)?;
    Ok(json!({
        "credentialId": encode(saved.credential_id.to_vec()), "userHandle": encode(user_handle),
        "attestationObject": encode(response.as_webauthn_bytes().to_vec()), "authenticatorData": encode(response.auth_data.to_vec()),
        "saved": SavedPasskey { credential_id: encode(saved.credential_id.to_vec()), rp_id: saved.rp_id.clone(), user_name: saved.username.clone().unwrap_or_default(), user_display_name: saved.user_display_name.clone().unwrap_or_default(), state: serde_json::to_string(&stored).map_err(|_| "Could not serialize the passkey.")? }
    }))
}
fn get(request: Get) -> Result<Value, String> {
    rp(&request.rp_id)?;
    if request.state.len() > 20_000 || request.allow_credential_ids.len() > 100 {
        return Err("Invalid passkey request.".into());
    }
    let stored: StoredPasskey =
        serde_json::from_str(&request.state).map_err(|_| "Invalid passkey state.")?;
    if stored.rp_id != request.rp_id
        || (!request.allow_credential_ids.is_empty()
            && !request
                .allow_credential_ids
                .contains(&encode(&stored.credential_id)))
    {
        return Err("This passkey does not match the website's request.".into());
    }
    let mut auth =
        authenticator(VaultStore(vec![stored.passkey().map_err(engine)?])).map_err(engine)?;
    let response = block_on(auth.get_assertion(ctap2::get_assertion::Request {
        rp_id: request.rp_id,
        client_data_hash: hash(&request.client_data_hash)?.into(),
        allow_list: Some(vec![descriptor(encode(&stored.credential_id))?]),
        extensions: None,
        options: ctap2::get_assertion::Options { up: true, uv: true },
        pin_auth: None,
        pin_protocol: None,
    }))
    .map_err(|_| "The passkey engine rejected this assertion.")?;
    Ok(
        json!({"credentialId": encode(&stored.credential_id), "userHandle": stored.user_handle.map(encode), "authenticatorData": encode(response.auth_data.to_vec()), "signature": encode(response.signature.to_vec())}),
    )
}
// The signed/encrypted format is shared with core/crypto.ts. Cross-language tests
// decrypt and verify native records with libsodium rather than trusting this code.
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            format!(
                "{{{}}}",
                entries
                    .into_iter()
                    .map(|(k, v)| format!("{}:{}", json!(k), canonical(v)))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        Value::Array(values) => format!(
            "[{}]",
            values.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        _ => value.to_string(),
    }
}
fn signing_key(registration: &Registration) -> Result<SigningKey, String> {
    let mut bytes = decode(&registration.sign_private)?;
    if bytes.len() != 64 {
        bytes.zeroize();
        return Err("Invalid account signing identity.".into());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes[..32]);
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    bytes.zeroize();
    if encode(key.verifying_key().to_bytes()) != registration.sign_key {
        return Err("Account signing identity changed.".into());
    }
    Ok(key)
}
fn sign(key: &SigningKey, purpose: &str, value: &Value) -> String {
    encode(
        key.sign(format!("{purpose}\0{}", canonical(value)).as_bytes())
            .to_bytes(),
    )
}
fn encrypt_record(
    registration: &Registration,
    item: &Value,
    revision: u64,
    key: &SigningKey,
) -> Result<Value, String> {
    if registration.vault.epoch == 0
        || registration.vault.name.is_empty()
        || registration.vault.name.len() > 400
    {
        return Err("Invalid vault key version or name.".into());
    }
    let id = item["id"].as_str().ok_or("Invalid item ID.")?;
    let mut vault_key = decode(&registration.vault.key)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&vault_key).map_err(|_| "Invalid vault key.");
    vault_key.zeroize();
    let cipher = cipher?;
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let context = format!(
        "item:{}:{id}:{}:{revision}",
        registration.vault.id, registration.vault.epoch
    );
    let mut plaintext = canonical(item);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_bytes(),
                aad: context.as_bytes(),
            },
        )
        .map_err(|_| "Could not encrypt the credential.");
    plaintext.zeroize();
    let mut record = json!({"id": id, "vaultId": registration.vault.id, "epoch": registration.vault.epoch, "revision": revision, "authorId": registration.account_id, "payload": {"v": 1, "nonce": encode(nonce), "data": encode(ciphertext?)}});
    record["signature"] = json!(sign(key, "record", &record));
    Ok(record)
}
fn publish(registration: Registration, saved: SavedPasskey) -> Result<Value, String> {
    saved.stored()?;
    let key = signing_key(&registration)?;
    let title = saved.rp_id.chars().take(200).collect::<String>();
    let item = json!({"id": uuid::Uuid::new_v4(), "kind": "login", "title": title,
        "fields": [{"id": "username", "label": "Username", "type": "text", "value": saved.user_name}, {"id": "website", "label": "Website", "type": "url", "value": format!("https://{}", saved.rp_id)}],
        "notes": "", "attachments": [], "favorite": false, "updatedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true), "passkeys": [saved]});
    let record = encrypt_record(&registration, &item, 1, &key)?;
    upload(&registration, &key, &record, &[])?;
    Ok(json!({"itemId":record["id"],"vaultId":registration.vault.id,"title":title}))
}
fn password_url(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|_| "Invalid login website.")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("Passwords require an HTTPS website without embedded credentials.".into());
    }
    Ok(url)
}
fn save_password(
    registration: Registration,
    login: Password,
    previous: Option<Value>,
) -> Result<Value, String> {
    let url = password_url(&login.url)?;
    if login.password.is_empty()
        || login.password.chars().count() > 100_000
        || login.username.chars().count() > 100_000
        || login.url.len() > 100_000
    {
        return Err("Invalid login fields.".into());
    }
    let key = signing_key(&registration)?;
    let (mut item, revision) = if let Some(record) = previous {
        let id = record["id"].as_str().ok_or("Invalid update identity.")?;
        uuid::Uuid::parse_str(id).map_err(|_| "Invalid update identity.")?;
        let revision = record["revision"]
            .as_u64()
            .filter(|r| *r > 0 && *r < 9_007_199_254_740_991)
            .ok_or("Invalid update revision.")?;
        if record["vaultId"] != json!(registration.vault.id)
            || record["epoch"] != json!(registration.vault.epoch)
            || record["payload"]["v"] != 1
        {
            return Err("This login cannot be updated in the selected vault.".into());
        }
        let vault_key = Zeroizing::new(decode(&registration.vault.key)?);
        let cipher =
            XChaCha20Poly1305::new_from_slice(&vault_key).map_err(|_| "Invalid vault key.")?;
        let nonce = decode(
            record["payload"]["nonce"]
                .as_str()
                .ok_or("Invalid update payload.")?,
        )?;
        if nonce.len() != 24 {
            return Err("Invalid update nonce.".into());
        }
        let ciphertext = decode(
            record["payload"]["data"]
                .as_str()
                .ok_or("Invalid update payload.")?,
        )?;
        let context = format!(
            "item:{}:{id}:{}:{revision}",
            registration.vault.id, registration.vault.epoch
        );
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: context.as_bytes(),
                    },
                )
                .map_err(|_| "Could not decrypt the saved login baseline.")?,
        );
        let item: Value =
            serde_json::from_slice(&plaintext).map_err(|_| "Invalid login baseline.")?;
        let fields = item["fields"].as_array().ok_or("Invalid login fields.")?;
        let field = |id: &str| {
            fields
                .iter()
                .find(|f| f["id"] == id)
                .and_then(|f| f["value"].as_str())
        };
        if item["id"] != id
            || item["kind"] != "login"
            || !item["archivedAt"].is_null()
            || !item["trashedAt"].is_null()
            || field("username").unwrap_or("") != login.username
            || password_url(field("website").ok_or("Missing login website.")?)?.origin()
                != url.origin()
        {
            return Err("The update does not match this website and account.".into());
        }
        (item, revision + 1)
    } else {
        (
            json!({"id": uuid::Uuid::new_v4(), "kind": "login", "title": url.host_str().unwrap_or_default().chars().take(200).collect::<String>(),
            "fields": [{"id": "username", "label": "Username", "type": "text", "value": login.username}, {"id": "website", "label": "Website", "type": "url", "value": login.url}, {"id": "password", "label": "Password", "type": "secret", "value": ""}],
            "notes": "", "attachments": [], "favorite": false}),
            1,
        )
    };
    let fields = item["fields"]
        .as_array_mut()
        .ok_or("Invalid login fields.")?;
    let password_field = fields
        .iter_mut()
        .find(|f| f["id"] == "password")
        .ok_or("Missing password field.")?;
    password_field["value"] = json!(login.password);
    item["updatedAt"] = json!(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true));
    let record = encrypt_record(&registration, &item, revision, &key)?;
    let attachments = item["attachments"]
        .as_array()
        .ok_or("Invalid login attachments.")?
        .iter()
        .map(|a| a["id"].clone())
        .collect::<Vec<_>>();
    upload(&registration, &key, &record, &attachments)?;
    let result = json!({"id":item["id"],"title":item["title"],"url":login.url,"username":login.username,"password":login.password,"record":record});
    fn wipe_value(value: &mut Value) {
        match value {
            Value::String(s) => s.zeroize(),
            Value::Array(values) => values.iter_mut().for_each(wipe_value),
            Value::Object(values) => values.values_mut().for_each(wipe_value),
            _ => {}
        }
    }
    wipe_value(&mut item);
    Ok(result)
}
fn upload(
    registration: &Registration,
    key: &SigningKey,
    record: &Value,
    attachments: &[Value],
) -> Result<(), String> {
    let url = Url::parse(&registration.api_url).map_err(|_| "Invalid vault server.")?;
    if url.origin().ascii_serialization() != registration.api_url
        || !url.username().is_empty()
        || url.password().is_some()
        || (url.scheme() != "https" && !(registration.allow_insecure && url.scheme() == "http"))
    {
        return Err("A secure vault server is required.".into());
    }
    let http = HttpClient::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|_| "Could not initialize the secure connection.")?;
    let response =
        |result: Result<reqwest::blocking::Response, reqwest::Error>| -> Result<Value, String> {
            let result = result.map_err(|_| "The vault server could not confirm this save. Open Dovo Pass and sync before trying again.")?;
            if !result.status().is_success() {
                return Err(format!(
                    "The vault server rejected the operation (HTTP {}). Open Dovo Pass, sync and refresh system credentials.",
                    result.status().as_u16()
                ));
            }
            let mut bytes = Zeroizing::new(Vec::new());
            result
                .take(8 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| "Could not read the vault server response.")?;
            if bytes.len() > 8 * 1024 * 1024 {
                return Err("The vault server response is too large.".into());
            }
            serde_json::from_slice(&bytes).map_err(|_| "Invalid vault server response.".into())
        };
    let challenge = response(
        http.post(format!("{}/auth/challenge", registration.api_url))
            .json(&json!({"accountId": registration.account_id}))
            .send(),
    )?;
    let expires = challenge["expiresAt"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .ok_or("Invalid authentication challenge.")?;
    if challenge.as_object().is_none_or(|v| v.len() != 4)
        || challenge["accountId"] != json!(registration.account_id)
        || challenge["id"]
            .as_str()
            .and_then(|s| uuid::Uuid::parse_str(s).ok())
            .is_none()
        || challenge["nonce"]
            .as_str()
            .and_then(|s| decode(s).ok())
            .is_none_or(|b| b.len() != 32)
        || expires <= Utc::now()
        || expires > Utc::now() + chrono::Duration::minutes(2)
    {
        return Err("Invalid authentication challenge.".into());
    }
    let mut auth = response(http.post(format!("{}/auth/verify",registration.api_url)).json(&json!({"challengeId":challenge["id"],"signature":sign(key,"authentication",&challenge)})).send())?;
    let token = Zeroizing::new(
        auth["token"]
            .as_str()
            .ok_or("Invalid session response.")?
            .to_owned(),
    );
    if decode(&token)?.len() != 32 {
        return Err("Invalid session response.".into());
    }
    if let Value::String(value) = &mut auth["token"] {
        value.zeroize();
    }
    let saved_result = response(
        http.put(format!(
            "{}/vaults/{}/items/{}",
            registration.api_url,
            registration.vault.id,
            record["id"].as_str().ok_or("Invalid item ID.")?
        ))
        .bearer_auth(token.as_str())
        .json(&json!({"record":record,"blobs":[],"attachmentIds":attachments}))
        .send(),
    );
    let logout = response(
        http.post(format!("{}/auth/logout", registration.api_url))
            .bearer_auth(token.as_str())
            .send(),
    );
    let saved = saved_result?;
    logout?;
    if &saved != record {
        return Err("The vault server did not confirm the encrypted credential record.".into());
    }
    Ok(())
}
pub fn execute(input: &str) -> String {
    let result = if input.len() > 8 * 1024 * 1024 {
        Err("Native request is too large.".into())
    } else {
        serde_json::from_str::<Command>(input).map_err(|_| "Invalid native credential request.".into()).and_then(|command| match command {
            Command::Create {request} => create(request), Command::Get {request} => get(request),
            Command::Publish {registration,saved} => publish(registration,saved),
            Command::SavePassword {registration,login,previous} => save_password(registration,login,previous),
            Command::ValidateRp {origin,rp_id} => block_on(validate_rp(&origin,Some(rp_id))).map(Value::String).map_err(engine),
            Command::Metadata {state} => serde_json::from_str::<StoredPasskey>(&state).map_err(|_| "Invalid passkey state.".into()).map(|p| json!({"credentialId":encode(p.credential_id),"rpId":p.rp_id,"userHandle":p.user_handle.map(encode)})),
        })
    };
    match result {
        Ok(value) => json!({"value":value}).to_string(),
        Err(error) => json!({"error":error}).to_string(),
    }
}

#[repr(C)]
pub struct DovoBuffer {
    pub data: *mut u8,
    pub len: usize,
}
/// # Safety
/// `data` must refer to `len` readable bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dovo_pass_execute(data: *const u8, len: usize) -> DovoBuffer {
    let output = std::panic::catch_unwind(|| {
        if data.is_null() || len > 8 * 1024 * 1024 {
            return json!({"error":"Invalid native input."}).to_string();
        }
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        match std::str::from_utf8(bytes) {
            Ok(value) => execute(value),
            Err(_) => json!({"error":"Invalid native input."}).to_string(),
        }
    })
    .unwrap_or_else(|_| json!({"error":"The credential operation failed."}).to_string());
    let mut bytes = output.into_bytes().into_boxed_slice();
    let buffer = DovoBuffer {
        data: bytes.as_mut_ptr(),
        len: bytes.len(),
    };
    std::mem::forget(bytes);
    buffer
}
/// # Safety
/// `buffer` must be an unfreed result from `dovo_pass_execute`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dovo_pass_free(buffer: DovoBuffer) {
    if !buffer.data.is_null() {
        let mut bytes =
            unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(buffer.data, buffer.len)) };
        bytes.zeroize();
    }
}
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_dovocode_pass_autofill_DovoPasskeyEngine_execute(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    input: jni::objects::JString,
) -> jni::sys::jstring {
    let output = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match env.get_string(&input) {
            Ok(input) => {
                let input = Zeroizing::new(String::from(input));
                execute(&input)
            }
            Err(_) => json!({"error":"Invalid native input."}).to_string(),
        }
    }))
    .unwrap_or_else(|_| json!({"error":"The credential operation failed."}).to_string());
    let output = Zeroizing::new(output);
    match env.new_string(output.as_str()) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}
