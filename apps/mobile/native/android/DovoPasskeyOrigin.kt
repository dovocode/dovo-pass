package com.dovocode.pass.autofill

import android.content.Context
import android.util.Base64
import androidx.credentials.provider.CallingAppInfo
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection
import org.json.JSONObject

object DovoPasskeyOrigin {
    fun encode(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    fun decode(value: String): ByteArray = Base64.decode(value, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    fun hash(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    // Run off the UI thread. Never accept an origin from an unverified browser.
    fun verify(context: Context, caller: CallingAppInfo, rpId: String): String {
        val allowlist = context.assets.open("dovo_privileged_browsers.json").bufferedReader().use { it.readText() }
        val origin = caller.getOrigin(allowlist)
        if (origin != null) {
            require(URI(origin).scheme == "https") { "Passkeys require HTTPS." }
            DovoPasskeyEngine.call(JSONObject().put("operation", "validate-rp").put("origin", origin).put("rpId", rpId))
            return origin
        }
        DovoPasskeyEngine.call(JSONObject().put("operation", "validate-rp").put("origin", "https://$rpId").put("rpId", rpId))
        val signers = caller.signingInfo.apkContentsSigners
        require(signers.size == 1) { "Apps with multiple signing certificates are unsupported." }
        val digest = hash(signers[0].toByteArray())
        val fingerprint = digest.joinToString(":") { "%02X".format(it) }
        val connection = URL("https://$rpId/.well-known/assetlinks.json").openConnection() as HttpsURLConnection
        connection.connectTimeout = 10000
        connection.readTimeout = 10000
        connection.instanceFollowRedirects = false
        try {
            require(connection.responseCode == 200) { "The website could not verify this app." }
            val bytes = connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val chunk = ByteArray(4096)
                while (true) {
                    val count = input.read(chunk)
                    if (count < 0) break
                    require(output.size() + count <= 128 * 1024) { "The website's app associations are too large." }
                    output.write(chunk, 0, count)
                }
                output.toByteArray()
            }
            require(bytes.size <= 128 * 1024) { "The website's app associations are too large." }
            val statements = org.json.JSONArray(String(bytes, Charsets.UTF_8))
            val verified = (0 until statements.length()).any { index ->
                val statement = statements.getJSONObject(index)
                val relations = statement.optJSONArray("relation") ?: return@any false
                val target = statement.optJSONObject("target") ?: return@any false
                val certs = target.optJSONArray("sha256_cert_fingerprints") ?: return@any false
                (0 until relations.length()).any { relations.optString(it) == "delegate_permission/common.get_login_creds" } &&
                    target.optString("namespace") == "android_app" && target.optString("package_name") == caller.packageName &&
                    (0 until certs.length()).any { certs.optString(it).equals(fingerprint, ignoreCase = true) }
            }
            require(verified) { "This website has not authorized the calling app for passkeys." }
            return "android:apk-key-hash:${encode(digest)}"
        } finally { connection.disconnect() }
    }
    fun extensions(options: JSONObject) {
        val extensions = options.optJSONObject("extensions") ?: return
        for (key in extensions.keys()) require(
            key == "credProps" && extensions.get(key) is Boolean ||
                key == "enforceCredentialProtectionPolicy" && extensions.get(key) == false
        ) { "This passkey security extension is unsupported: $key" }
    }
}
