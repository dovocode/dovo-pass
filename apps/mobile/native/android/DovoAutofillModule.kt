package com.dovocode.pass.autofill

import android.app.Activity
import android.app.KeyguardManager
import android.content.ComponentName
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.autofill.AutofillManager
import android.content.Context
import android.content.Intent
import com.facebook.react.bridge.*

class DovoAutofillModule(private val context: ReactApplicationContext) : ReactContextBaseJavaModule(context) {
    private val stateLock = Any()
    private var pending: Promise? = null
    private var snapshot: String? = null
    private var expectedId: String? = null
    private fun currentId() = if (DovoAutofillStore.hasSnapshot(context)) DovoCredentialSnapshot.read(context).optString("id", "legacy") else "none"
    private val listener = object : BaseActivityEventListener() {
        override fun onActivityResult(activity: Activity, requestCode: Int, resultCode: Int, data: Intent?) {
            if (requestCode != 4731) return
            synchronized(stateLock) {
                val promise = pending ?: return
                val value = snapshot
                val expected = expectedId
                pending = null; snapshot = null; expectedId = null
                if (resultCode != Activity.RESULT_OK) {
                    promise.reject("CANCELLED", "Device authentication was cancelled."); return
                }
                try {
                    if (value == null) promise.resolve(currentId())
                    else {
                        synchronized(DovoAutofillStore) {
                            check(currentId() == expected) { "System credentials changed during sync. Refresh them again." }
                            DovoAutofillStore.save(context, value)
                        }
                        promise.resolve(null)
                    }
                }
                catch (e: Exception) { promise.reject("AUTOFILL", e.message, e) }
            }
        }
    }
    init { context.addActivityEventListener(listener) }
    override fun getName() = "DovoAutofill"
    @ReactMethod fun beginRefresh(promise: Promise) = authenticate(null, null, promise)
    @ReactMethod fun save(value: String, expected: String, promise: Promise) = authenticate(value, expected, promise)
    private fun authenticate(value: String?, expected: String?, promise: Promise) {
        synchronized(stateLock) {
            if (pending != null) { promise.reject("BUSY", "Device authentication is already open."); return }
            val activity = context.currentActivity
            val manager = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
            if (activity == null || !manager.isDeviceSecure) { promise.reject("DEVICE_LOCK", "Set a device screen lock before enabling autofill."); return }
            val intent = manager.createConfirmDeviceCredentialIntent("Dovo Pass", "Authorize the encrypted system credentials.")
            if (intent == null) { promise.reject("DEVICE_LOCK", "Device authentication is unavailable."); return }
            try {
                if (value != null) DovoCredentialSnapshot.parse(value)
                pending = promise; snapshot = value; expectedId = expected
                activity.startActivityForResult(intent, 4731)
            } catch (e: Exception) { pending = null; snapshot = null; expectedId = null; promise.reject("AUTOFILL", e.message, e) }
        }
    }
    @ReactMethod fun status(promise: Promise) {
        try {
            val autofill = context.getSystemService(AutofillManager::class.java)
            val credentialManager = if (Build.VERSION.SDK_INT >= 34) context.getSystemService(android.credentials.CredentialManager::class.java) else null
            promise.resolve(Arguments.createMap().apply {
                putBoolean("passwordsEnabled", autofill?.hasEnabledAutofillServices() == true)
                putBoolean("passkeysEnabled", Build.VERSION.SDK_INT >= 34 && credentialManager?.isEnabledCredentialProviderService(ComponentName(context, DovoCredentialProviderService::class.java)) == true)
                putBoolean("passkeysAvailable", Build.VERSION.SDK_INT >= 34)
                putBoolean("configured", DovoAutofillStore.hasSnapshot(context))
            })
        } catch (e: Exception) { promise.reject("AUTOFILL", e.message, e) }
    }
    @ReactMethod fun openSettings(kind: String, promise: Promise) {
        val activity = context.currentActivity ?: run { promise.reject("ACTIVITY", "Open Dovo Pass to configure system credentials."); return }
        activity.runOnUiThread {
            try {
                if (kind == "credentials") {
                    check(Build.VERSION.SDK_INT >= 34) { "System passkeys require Android 14 or later." }
                    androidx.credentials.CredentialManager.create(context).createSettingsPendingIntent().send()
                } else {
                    activity.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${context.packageName}")))
                }
                promise.resolve(null)
            } catch (e: Exception) { promise.reject("SETTINGS", e.message, e) }
        }
    }
    @ReactMethod fun clear(promise: Promise) {
        synchronized(stateLock) {
            pending?.reject("CANCELLED", "System credentials were removed."); pending = null; snapshot = null; expectedId = null
            try { DovoAutofillStore.clear(context); promise.resolve(null) }
            catch (e: Exception) { promise.reject("AUTOFILL", e.message, e) }
        }
    }
    override fun invalidate() {
        context.removeActivityEventListener(listener)
        synchronized(stateLock) {
            pending?.reject("CANCELLED", "Dovo Pass closed."); pending = null; snapshot = null; expectedId = null
        }
        super.invalidate()
    }
}
