package com.dovocode.pass.autofill

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.credentials.provider.CallingAppInfo
import java.net.URI
import org.json.JSONObject

object DovoPasswordOrigin {
    private fun allowlist(context: Context) = context.assets.open("dovo_privileged_browsers.json").bufferedReader().use { it.readText() }
    fun caller(context: Context, packageName: String): CallingAppInfo {
        require(Build.VERSION.SDK_INT >= 28) { "Verified password autofill requires Android 9 or later." }
        val info = context.packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        return CallingAppInfo(packageName, info.signingInfo ?: error("The app's signing identity is unavailable."))
    }
    private fun origin(value: String): String {
        val uri = URI(value)
        require(uri.scheme == "https" && uri.host != null && uri.userInfo == null) { "Passwords require an HTTPS website." }
        val port = if (uri.port == -1 || uri.port == 443) "" else ":${uri.port}"
        return "https://${uri.host.lowercase()}$port"
    }
    fun browserOrigin(context: Context, caller: CallingAppInfo): String? = caller.getOrigin(allowlist(context))?.let { origin(it) }
    fun verify(context: Context, caller: CallingAppInfo, website: String): String {
        val target = origin(website)
        val browser = browserOrigin(context, caller)
        if (browser != null) {
            require(browser == target) { "This password belongs to a different website origin." }
        } else {
            val uri = URI(target)
            require(uri.port == -1) { "Native app passwords require the standard HTTPS port." }
            DovoPasskeyOrigin.verify(context, caller, uri.host)
        }
        return target
    }
    private fun trustedBrowser(context: Context, caller: CallingAppInfo): Boolean {
        val signers = caller.signingInfo.apkContentsSigners
        if (signers.size != 1) return false
        val fingerprint = DovoPasskeyOrigin.hash(signers[0].toByteArray()).joinToString(":") { "%02X".format(it) }
        val apps = JSONObject(allowlist(context)).getJSONArray("apps")
        return (0 until apps.length()).any { i ->
            val info = apps.getJSONObject(i).getJSONObject("info")
            val certs = info.getJSONArray("signatures")
            info.getString("package_name") == caller.packageName && (0 until certs.length()).any { j -> certs.getJSONObject(j).getString("cert_fingerprint_sha256").equals(fingerprint, true) }
        }
    }
    // AssistStructure's webDomain is an app assertion. Only pinned browsers may
    // assert it without a website's signed-package association.
    fun verifyAutofill(context: Context, packageName: String, website: String): String {
        val caller = caller(context, packageName)
        val target = origin(website)
        if (!trustedBrowser(context, caller)) verify(context, caller, target)
        return target
    }
    fun matchesAutofill(context: Context, packageName: String, domain: String?, website: String): Boolean {
        val target = origin(website)
        if (domain != null && target != origin("https://$domain")) return false
        if (domain == null && trustedBrowser(context, caller(context, packageName))) return false
        verifyAutofill(context, packageName, target)
        return true
    }
}
