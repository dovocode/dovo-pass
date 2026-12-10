package com.dovocode.pass.autofill

import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import android.view.WindowManager
import androidx.credentials.*
import androidx.credentials.provider.*
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialUnknownException
import java.util.UUID
import java.util.concurrent.Executors
import org.json.JSONArray
import org.json.JSONObject

class DovoPasskeyActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val authenticationCancellation = CancellationSignal()
    @Volatile private var authenticatedAt = 0L
    private var authenticating = false
    private var snapshot: JSONObject? = null
    private fun live() = !isFinishing && !isDestroyed && authenticatedAt != 0L && SystemClock.elapsedRealtime() - authenticatedAt < 120000
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (state != null) { finish(); return }
        val manager = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        if (!manager.isDeviceSecure) { showError("Set a secure device screen lock before using Dovo Pass system credentials."); return }
        authenticating = true
        val prompt = BiometricPrompt.Builder(this)
            .setTitle("Unlock Dovo Pass")
            .setSubtitle("Approve access to your device-protected credentials")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .setConfirmationRequired(true)
            .build()
        prompt.authenticate(authenticationCancellation, mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                authenticating = false
                if (!isFinishing && !isDestroyed) finish()
            }
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                authenticating = false
                if (isFinishing || isDestroyed) return
                authenticatedAt = SystemClock.elapsedRealtime()
                background {
                    snapshot = DovoCredentialSnapshot.read(this@DovoPasskeyActivity)
                    when (intent.action) {
                        "query" -> query()
                        "create" -> prepareCreate()
                        "create-password" -> preparePasswordCreate()
                        else -> if (intent.action?.startsWith("password:") == true) preparePasswordGet() else prepareGet()
                    }
                }
            }
        })
    }
    private fun background(action: () -> Unit) {
        worker.execute {
            try { check(live()) { "This request expired. Try again." }; action() }
            catch (e: Exception) { runOnUiThread { if (!isFinishing && !isDestroyed) showError(e.message ?: "The credential request failed.") } }
        }
    }
    private fun credentialIds(array: JSONArray?): List<String> = if (array == null) emptyList() else (0 until array.length()).map { array.getJSONObject(it).getString("id") }
    private fun requireCurrent() {
        val expected = snapshot?.optString("id") ?: error("The provider locked.")
        check(expected.isNotEmpty() && DovoCredentialSnapshot.read(this).optString("id") == expected) { "System credentials changed. Try again." }
    }
    private fun keys(): List<JSONObject> {
        val values = snapshot?.optJSONArray("passkeys") ?: JSONArray()
        return (0 until values.length()).map { values.getJSONObject(it) }
    }
    private fun matches(key: JSONObject, request: JSONObject): Boolean = key.getString("rpId") == request.optString("rpId") &&
        (credentialIds(request.optJSONArray("allowCredentials")).let { it.isEmpty() || key.getString("credentialId") in it })
    private fun query() {
        val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) ?: error("Missing system credential request.")
        val caller = request.callingAppInfo ?: error("The system did not identify the requesting app.")
        val entries = mutableListOf<CredentialEntry>()
        for (option in request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()) {
            val options = JSONObject(option.requestJson)
            val rpId = options.getString("rpId")
            DovoPasskeyOrigin.verify(this, caller, rpId)
            for (key in keys().filter { matches(it, options) }) {
                val pending = PendingIntent.getActivity(this, 0,
                    Intent(this, DovoPasskeyActivity::class.java).setAction("get:${UUID.randomUUID()}").putExtra("credentialId", key.getString("credentialId")),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)
                entries.add(PublicKeyCredentialEntry(this, key.getString("userName").ifEmpty { "Passkey account" }, pending, option, displayName = key.getString("userDisplayName"), isAutoSelectAllowed = false))
            }
        }
        for (option in request.beginGetCredentialOptions.filterIsInstance<BeginGetPasswordOption>()) {
            for (password in passwords()) {
                if (password.getString("username").isEmpty()) continue
                if (option.allowedUserIds.isNotEmpty() && password.getString("username") !in option.allowedUserIds) continue
                try { DovoPasswordOrigin.verify(this, caller, password.getString("url")) } catch (_: Exception) { continue }
                val pending = PendingIntent.getActivity(this, 0, Intent(this, DovoPasskeyActivity::class.java)
                    .setAction("password:${UUID.randomUUID()}").putExtra("passwordId", password.getString("id")), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)
                entries.add(PasswordCredentialEntry(this, password.getString("username").ifEmpty { "Saved account" }, pending, option,
                    displayName = password.getString("title"), isAutoSelectAllowed = false))
            }
        }
        runOnUiThread {
            if (!live()) { finish(); return@runOnUiThread }
            val result = Intent()
            PendingIntentHandler.setBeginGetCredentialResponse(result, BeginGetCredentialResponse(credentialEntries = entries))
            setResult(RESULT_OK, result); finish()
        }
    }
    private fun passwords(): List<JSONObject> {
        val values = snapshot?.optJSONArray("passwords") ?: JSONArray()
        return (0 until values.length()).map { values.getJSONObject(it) }
    }
    private fun preparePasswordGet() {
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: error("Missing password request.")
        val selected = passwords().firstOrNull { it.getString("id") == intent.getStringExtra("passwordId") } ?: error("Refresh system credentials in Dovo Pass.")
        require(request.credentialOptions.filterIsInstance<GetPasswordOption>().any { it.allowedUserIds.isEmpty() || selected.getString("username") in it.allowedUserIds }) { "This account was not requested." }
        val origin = DovoPasswordOrigin.verify(this, request.callingAppInfo, selected.getString("url"))
        confirm("Fill password", "$origin\nAccount: ${selected.getString("username")}") {
            requireCurrent()
            val result = Intent()
            PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PasswordCredential(selected.getString("username"), selected.getString("password"))))
            runOnUiThread { if (live()) { setResult(RESULT_OK, result); finish() } }
        }
    }
    private fun preparePasswordCreate() {
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: error("Missing password save request.")
        val calling = request.callingRequest as? CreatePasswordRequest ?: error("Invalid password save request.")
        val registration = snapshot?.optJSONObject("registration") ?: error("Select a writable vault and update system credentials in Dovo Pass.")
        val browser = DovoPasswordOrigin.browserOrigin(this, request.callingAppInfo)
        if (browser != null) { savePassword(browser, calling, request.callingAppInfo, registration); return }
        // Credential Manager supplies no website for native-app password saves.
        // Ask for it, then verify the app's exact package/signing certificate.
        runOnUiThread {
            if (!live()) { finish(); return@runOnUiThread }
            val website = android.widget.EditText(this).apply { hint = "https://example.com"; inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_URI }
            AlertDialog.Builder(this).setTitle("Website for ${request.callingAppInfo.packageName}")
                .setMessage("Enter the account website. It must authorize this app before Dovo Pass can save the password.")
                .setView(website).setPositiveButton("Continue") { _, _ -> val value = website.text.toString(); background { savePassword(value, calling, request.callingAppInfo, registration) } }
                .setNegativeButton("Cancel") { _, _ -> finish() }.setOnCancelListener { finish() }.show()
        }
    }
    private fun savePassword(website: String, calling: CreatePasswordRequest, caller: CallingAppInfo, registration: JSONObject) {
        val origin = DovoPasswordOrigin.verify(this, caller, website)
        val matching = passwords().filter { password ->
            password.optJSONObject("record")?.getString("vaultId") == registration.getJSONObject("vault").getString("id") &&
                password.getString("username") == calling.id &&
                try { java.net.URI(password.getString("url")).let { uri -> "https://${uri.host.lowercase()}${if (uri.port == -1 || uri.port == 443) "" else ":${uri.port}"}" } == origin } catch (_: Exception) { false }
        }
        require(matching.size <= 1) { "Several logins match this account. Update the intended login in Dovo Pass." }
        val previous = matching.singleOrNull()
        confirm(if (previous == null) "Save password" else "Update password", "$origin\nAccount: ${calling.id}\nVault: ${registration.getJSONObject("vault").getString("name")}") {
            requireCurrent()
            val command = JSONObject().put("operation", "save-password").put("registration", registration)
                .put("login", JSONObject().put("url", origin).put("username", calling.id).put("password", calling.password))
            if (previous != null) command.put("previous", previous.getJSONObject("record"))
            val saved = DovoPasskeyEngine.value(command)
            check(live()) { "This request expired. Sync Dovo Pass to recover the saved login." }
            val current = snapshot ?: error("The provider locked.")
            val values = current.getJSONArray("passwords")
            val index = (0 until values.length()).firstOrNull { values.getJSONObject(it).getString("id") == saved.getString("id") }
            if (index == null) values.put(saved) else values.put(index, saved)
            val previousId = current.getString("id")
            current.put("id", UUID.randomUUID().toString())
            DovoAutofillStore.replace(this, previousId, current.toString())
            val result = Intent(); PendingIntentHandler.setCreateCredentialResponse(result, CreatePasswordResponse())
            runOnUiThread { if (live()) { setResult(RESULT_OK, result); finish() } }
        }
    }
    private fun clientData(type: String, options: JSONObject, origin: String, suppliedHash: ByteArray?, privileged: Boolean): Pair<String, String> {
        val challenge = options.getString("challenge")
        require(DovoPasskeyOrigin.decode(challenge).size in 16..1024) { "Invalid passkey challenge." }
        val bytes = JSONObject().put("type", type).put("challenge", challenge).put("origin", origin).put("crossOrigin", false).toString().toByteArray(Charsets.UTF_8)
        if (suppliedHash != null) {
            require(privileged && suppliedHash.size == 32) { "Only a trusted browser can supply a client-data hash." }
            // A browser supplying this hash owns the authoritative clientDataJSON.
            return Pair("", DovoPasskeyOrigin.encode(suppliedHash))
        }
        return Pair(DovoPasskeyOrigin.encode(bytes), DovoPasskeyOrigin.encode(DovoPasskeyOrigin.hash(bytes)))
    }
    private fun prepareCreate() {
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: error("Missing registration request.")
        val calling = request.callingRequest as? CreatePublicKeyCredentialRequest ?: error("Only passkey registration is supported.")
        val registration = snapshot?.optJSONObject("registration") ?: error("Open Dovo Pass and select a writable vault, then update system passwords and passkeys.")
        val options = JSONObject(calling.requestJson)
        DovoPasskeyOrigin.extensions(options)
        val rp = options.getJSONObject("rp")
        val rpId = rp.getString("id")
        val origin = DovoPasskeyOrigin.verify(this, request.callingAppInfo, rpId)
        val user = options.getJSONObject("user")
        val client = clientData("webauthn.create", options, origin, calling.clientDataHash, request.callingAppInfo.isOriginPopulated())
        val algorithms = options.getJSONArray("pubKeyCredParams")
        val supported = JSONArray()
        for (i in 0 until algorithms.length()) if (algorithms.getJSONObject(i).getString("type") == "public-key") supported.put(algorithms.getJSONObject(i).getInt("alg"))
        confirm("Save a passkey", "$origin\nPasskey domain: $rpId\nAccount: ${user.getString("name")}\nVault: ${registration.getJSONObject("vault").getString("name")}") {
            val existing = JSONArray()
            keys().filter { it.getString("rpId") == rpId }.forEach { key -> existing.put(JSONObject().put("credentialId",key.getString("credentialId")).put("rpId",rpId).put("userName",key.getString("userName")).put("userDisplayName",key.getString("userDisplayName")).put("state",key.getString("state"))) }
            val created = DovoPasskeyEngine.value(JSONObject().put("operation","create").put("request", JSONObject()
                .put("rpId",rpId).put("rpName",rp.getString("name")).put("userName",user.getString("name")).put("userDisplayName",user.getString("displayName"))
                .put("userHandle",user.getString("id")).put("clientDataHash",client.second).put("algorithms",supported)
                .put("excludedCredentialIds",JSONArray(credentialIds(options.optJSONArray("excludeCredentials")))).put("existing",existing)))
            check(live()) { "This request expired." }
            val saved = created.getJSONObject("saved")
            requireCurrent()
            val published = DovoPasskeyEngine.value(JSONObject().put("operation","publish").put("registration",registration).put("saved",saved))
            check(live()) { "This request expired. The encrypted record can be found by syncing Dovo Pass." }
            val current = snapshot ?: error("The provider locked.")
            val entry = JSONObject(saved.toString()).put("itemId",published.getString("itemId")).put("vaultId",published.getString("vaultId")).put("title",published.getString("title")).put("userHandle",created.getString("userHandle"))
            current.getJSONArray("passkeys").put(entry)
            val previousId = current.getString("id")
            current.put("id", UUID.randomUUID().toString())
            DovoAutofillStore.replace(this,previousId,current.toString())
            val extensionResults = JSONObject()
            if (options.optJSONObject("extensions")?.optBoolean("credProps") == true) extensionResults.put("credProps",JSONObject().put("rk",true))
            val response = JSONObject().put("id",created.getString("credentialId")).put("rawId",created.getString("credentialId")).put("type","public-key")
                .put("authenticatorAttachment","platform").put("clientExtensionResults",extensionResults)
                .put("response",JSONObject().put("clientDataJSON",client.first).put("attestationObject",created.getString("attestationObject")).put("transports",JSONArray().put("internal")))
            runOnUiThread {
                if (!live()) { finish(); return@runOnUiThread }
                val result = Intent(); PendingIntentHandler.setCreateCredentialResponse(result,CreatePublicKeyCredentialResponse(response.toString()))
                setResult(RESULT_OK,result); finish()
            }
        }
    }
    private fun prepareGet() {
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: error("Missing sign-in request.")
        val selected = keys().firstOrNull { it.getString("credentialId") == intent.getStringExtra("credentialId") } ?: error("Refresh system credentials in Dovo Pass.")
        val option = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull { matches(selected,JSONObject(it.requestJson)) } ?: error("This passkey does not match the requesting website.")
        val options = JSONObject(option.requestJson)
        DovoPasskeyOrigin.extensions(options)
        val rpId = options.getString("rpId")
        val origin = DovoPasskeyOrigin.verify(this,request.callingAppInfo,rpId)
        val client = clientData("webauthn.get",options,origin,option.clientDataHash,request.callingAppInfo.isOriginPopulated())
        confirm("Approve passkey sign-in", "$origin\nPasskey domain: $rpId\nAccount: ${selected.getString("userName")}") {
            requireCurrent()
            val assertion = DovoPasskeyEngine.value(JSONObject().put("operation","get").put("request",JSONObject().put("rpId",rpId).put("clientDataHash",client.second)
                .put("allowCredentialIds",JSONArray(credentialIds(options.optJSONArray("allowCredentials")))).put("state",selected.getString("state"))))
            requireCurrent()
            val response = JSONObject().put("id",assertion.getString("credentialId")).put("rawId",assertion.getString("credentialId")).put("type","public-key")
                .put("authenticatorAttachment","platform").put("clientExtensionResults",JSONObject())
                .put("response",JSONObject().put("clientDataJSON",client.first).put("authenticatorData",assertion.getString("authenticatorData")).put("signature",assertion.getString("signature")).put("userHandle",assertion.getString("userHandle")))
            runOnUiThread {
                if (!live()) { finish(); return@runOnUiThread }
                val result = Intent(); PendingIntentHandler.setGetCredentialResponse(result,GetCredentialResponse(PublicKeyCredential(response.toString())))
                setResult(RESULT_OK,result); finish()
            }
        }
    }
    private fun confirm(title: String, message: String, approve: () -> Unit) {
        runOnUiThread {
            if (!live()) { finish(); return@runOnUiThread }
            AlertDialog.Builder(this).setTitle(title).setMessage(message).setPositiveButton("Approve") { _, _ -> background(approve) }
                .setNegativeButton("Cancel") { _, _ -> finish() }.setOnCancelListener { finish() }.show()
        }
    }
    private fun showError(message: String) {
        AlertDialog.Builder(this).setTitle("Dovo Pass").setMessage(message).setPositiveButton("Close") { _, _ ->
            val result = Intent()
            if (intent.action?.startsWith("create") == true) PendingIntentHandler.setCreateCredentialException(result, CreateCredentialUnknownException(message))
            else PendingIntentHandler.setGetCredentialException(result, GetCredentialUnknownException(message))
            setResult(RESULT_OK,result); finish()
        }.setOnCancelListener { finish() }.show()
    }
    override fun onStop() { super.onStop(); if (!authenticating && authenticatedAt != 0L) finish() }
    override fun onDestroy() { authenticationCancellation.cancel(); snapshot = null; authenticatedAt = 0L; worker.shutdownNow(); super.onDestroy() }
}
