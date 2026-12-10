package com.dovocode.pass.autofill

import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.SystemClock
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.service.autofill.SaveInfo
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.EditText
import android.widget.RemoteViews
import org.json.JSONObject
import java.net.URI
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.Executors

class CredentialActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val cancellation = CancellationSignal()
    @Volatile private var snapshot: JSONObject? = null
    @Volatile private var authenticatedAt = 0L
    private var authenticating = false
    private fun live() = !isFinishing && !isDestroyed && authenticatedAt != 0L && SystemClock.elapsedRealtime() - authenticatedAt < 120000
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (state != null) { finish(); return }
        val manager = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        if (!manager.isDeviceSecure) { fail("Set a secure device screen lock first."); return }
        authenticating = true
        if (Build.VERSION.SDK_INT >= 30) {
            BiometricPrompt.Builder(this).setTitle("Unlock Dovo Pass").setSubtitle("Approve access to system credentials")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                .setConfirmationRequired(true).build().authenticate(cancellation, mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) { authenticating = false; finish() }
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) { authenticated() }
                })
        } else {
            val prompt = manager.createConfirmDeviceCredentialIntent("Unlock Dovo Pass", "Approve password autofill or saving")
            if (prompt == null) { authenticating = false; fail("Device authentication is unavailable."); return }
            startActivityForResult(prompt, 8821)
        }
    }
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 8821 && resultCode == RESULT_OK) authenticated() else { authenticating = false; finish() }
    }
    private fun authenticated() {
        authenticating = false
        if (isFinishing || isDestroyed) return
        authenticatedAt = SystemClock.elapsedRealtime()
        background {
            snapshot = DovoCredentialSnapshot.read(this)
            if (intent.action?.startsWith("save:") == true) prepareSave() else choose()
        }
    }
    private fun background(action: () -> Unit) {
        worker.execute {
            try { check(live()) { "This request expired. Try again." }; action() }
            catch (e: Exception) { runOnUiThread { if (!isFinishing && !isDestroyed) fail(e.message ?: "The password request failed.") } }
        }
    }
    private fun current(): JSONObject = snapshot ?: error("System credentials are locked.")
    private fun requireCurrent() {
        val expected = current().optString("id")
        check(expected.isNotEmpty() && DovoCredentialSnapshot.read(this).optString("id") == expected) { "Refresh system credentials in Dovo Pass before continuing." }
    }
    private fun passwords(): List<JSONObject> = current().getJSONArray("passwords").let { values -> (0 until values.length()).map { values.getJSONObject(it) } }
    private fun packageNameForRequest() = intent.getStringExtra("package") ?: error("The system did not identify the requesting app.")
    private fun choose() {
        val domain = intent.getStringExtra("domain")?.lowercase()
        val requestingPackage = packageNameForRequest()
        if (intent.getBooleanExtra("generate", false)) {
            if (domain == null) {
                runOnUiThread {
                    if (!live()) { finish(); return@runOnUiThread }
                    val website = EditText(this).apply { hint = "https://example.com"; inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_URI }
                    AlertDialog.Builder(this).setTitle("Account website").setMessage("Enter the website that authorizes $requestingPackage before generating a password.")
                        .setView(website).setPositiveButton("Continue") { _, _ -> val value = website.text.toString(); background { generate(value) } }
                        .setNegativeButton("Cancel") { _, _ -> finish() }.setOnCancelListener { finish() }.show()
                }
            } else generate("https://$domain")
            return
        }
        val entries = passwords().filter { password ->
            try { DovoPasswordOrigin.matchesAutofill(this, requestingPackage, domain, password.getString("url")) }
            catch (_: Exception) { false } // Unverified destinations are never offered.
        }
        runOnUiThread {
            if (!live()) { finish(); return@runOnUiThread }
            if (entries.isEmpty()) { fail("No verified matching login. Save a login for this HTTPS website and refresh system credentials in Dovo Pass. Native apps must publish a matching website association."); return@runOnUiThread }
            AlertDialog.Builder(this).setTitle("Choose login for ${domain ?: requestingPackage}")
                .setItems(entries.map { "${it.getString("title")} · ${it.getString("username")}" }.toTypedArray()) { _, index ->
                    val item = entries[index]
                    confirm("Fill password", "${item.getString("url")}\nApp: $requestingPackage\nAccount: ${item.getString("username")}") {
                        DovoPasswordOrigin.matchesAutofill(this, requestingPackage, domain, item.getString("url")).also { check(it) }
                        requireCurrent(); fill(item.getString("username"), item.getString("password"))
                    }
                }.setNegativeButton("Cancel") { _, _ -> finish() }.setOnCancelListener { finish() }.show()
        }
    }
    private fun generate(website: String) {
        val origin = DovoPasswordOrigin.verifyAutofill(this, packageNameForRequest(), website)
        val registration = current().optJSONObject("registration") ?: error("Select a writable vault and refresh system credentials before generating a password.")
        runOnUiThread {
            if (!live()) { finish(); return@runOnUiThread }
            val username = EditText(this).apply { hint = "Username or email"; setText(intent.getStringExtra("usernameValue") ?: ""); inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS }
            AlertDialog.Builder(this).setTitle("Generate & save password")
                .setMessage("$origin\nVault: ${registration.getJSONObject("vault").getString("name")}\nA new login is saved before filling the form, so the generated password is recoverable if signup is interrupted.")
                .setView(username).setPositiveButton("Generate, save & fill") { _, _ ->
                    val account = username.text.toString()
                    background {
                        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%*-_=+"
                        val random = SecureRandom()
                        val password = (1..28).map { alphabet[random.nextInt(alphabet.length)] }.joinToString("")
                        publishPassword(registration, origin, account, password, null)
                        fill(account, password)
                    }
                }.setNegativeButton("Cancel") { _, _ -> finish() }.setOnCancelListener { finish() }.show()
        }
    }
    private fun fill(username: String?, password: String) {
        val passwordId = intent.getParcelableExtra<AutofillId>("password") ?: error("The system did not identify the password field.")
        val usernameId = intent.getParcelableExtra<AutofillId>("username")
        val ids = intent.getParcelableArrayListExtra<AutofillId>("confirmations") ?: arrayListOf(passwordId)
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply { setTextViewText(android.R.id.text1, "Dovo Pass") }
        val builder = Dataset.Builder(presentation)
        ids.forEach { builder.setValue(it, AutofillValue.forText(password)) }
        if (username != null && usernameId != null) builder.setValue(usernameId, AutofillValue.forText(username))
        val save = SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, arrayOf(passwordId))
        if (usernameId != null) save.setOptionalIds(arrayOf(usernameId))
        val response = FillResponse.Builder().addDataset(builder.build()).setSaveInfo(save.build()).build()
        runOnUiThread {
            if (!live()) { finish(); return@runOnUiThread }
            setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response)); finish()
        }
    }
    private fun prepareSave() {
        val domain = intent.getStringExtra("domain")
        if (domain != null) { save("https://$domain"); return }
        runOnUiThread {
            if (!live()) { finish(); return@runOnUiThread }
            val website = EditText(this).apply { hint = "https://example.com"; inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_URI }
            AlertDialog.Builder(this).setTitle("Website for ${packageNameForRequest()}")
                .setMessage("Enter the account website. Dovo Pass will verify that it authorizes this app.")
                .setView(website).setPositiveButton("Continue") { _, _ -> val value = website.text.toString(); background { save(value) } }
                .setNegativeButton("Cancel") { _, _ -> finish() }.setOnCancelListener { finish() }.show()
        }
    }
    private fun save(website: String) {
        val origin = DovoPasswordOrigin.verifyAutofill(this, packageNameForRequest(), website)
        val registration = current().optJSONObject("registration") ?: error("Select a writable vault and refresh system credentials in Dovo Pass before saving.")
        val username = intent.getStringExtra("usernameValue") ?: ""
        val password = intent.getStringExtra("passwordValue") ?: error("Missing password.")
        val matches = passwords().filter { entry ->
            entry.optJSONObject("record")?.getString("vaultId") == registration.getJSONObject("vault").getString("id") && entry.getString("username") == username &&
                try { URI(entry.getString("url")).let { it.scheme == "https" && it.host.equals(URI(origin).host, true) && (it.port == -1 || it.port == 443) } } catch (_: Exception) { false }
        }
        require(matches.size <= 1) { "Several logins match this account. Update the intended login in Dovo Pass." }
        val previous = matches.singleOrNull()
        confirm(if (previous == null) "Save password" else "Update password", "$origin\nAccount: $username\nVault: ${registration.getJSONObject("vault").getString("name")}") {
            publishPassword(registration, origin, username, password, previous)
            runOnUiThread { if (live()) AlertDialog.Builder(this).setTitle("Password saved").setMessage("Saved to your encrypted vault. Sync Dovo Pass to see it in the app.").setPositiveButton("Done") { _, _ -> finish() }.setOnCancelListener { finish() }.show() }
        }
    }
    private fun publishPassword(registration: JSONObject, origin: String, username: String, password: String, previous: JSONObject?) {
        DovoPasswordOrigin.verifyAutofill(this, packageNameForRequest(), origin)
        requireCurrent()
        val command = JSONObject().put("operation", "save-password").put("registration", registration)
            .put("login", JSONObject().put("url", origin).put("username", username).put("password", password))
        if (previous != null) command.put("previous", previous.getJSONObject("record"))
        val saved = DovoPasskeyEngine.value(command)
        check(live()) { "This request expired. Sync Dovo Pass to recover the saved login." }
        val values = current().getJSONArray("passwords")
        val index = (0 until values.length()).firstOrNull { values.getJSONObject(it).getString("id") == saved.getString("id") }
        if (index == null) values.put(saved) else values.put(index, saved)
        val expectedId = current().getString("id")
        current().put("id", UUID.randomUUID().toString())
        DovoAutofillStore.replace(this, expectedId, current().toString())
    }
    private fun confirm(title: String, message: String, approve: () -> Unit) {
        runOnUiThread {
            if (!live()) { finish(); return@runOnUiThread }
            AlertDialog.Builder(this).setTitle(title).setMessage(message).setPositiveButton("Approve") { _, _ -> background(approve) }
                .setNegativeButton("Cancel") { _, _ -> finish() }.setOnCancelListener { finish() }.show()
        }
    }
    private fun fail(message: String) {
        AlertDialog.Builder(this).setTitle("Dovo Pass").setMessage(message).setPositiveButton("Close") { _, _ -> finish() }.setOnCancelListener { finish() }.show()
    }
    override fun onStop() { super.onStop(); if (!authenticating && authenticatedAt != 0L) finish() }
    override fun onDestroy() { cancellation.cancel(); snapshot = null; authenticatedAt = 0; worker.shutdownNow(); super.onDestroy() }
}
