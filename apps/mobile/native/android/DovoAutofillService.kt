package com.dovocode.pass.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.*
import android.widget.RemoteViews
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import java.util.UUID

class DovoAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure ?: run { callback.onSuccess(null); return }
        val form = DovoAutofillFields.read(structure) ?: run { callback.onSuccess(null); return }
        if (!DovoAutofillStore.hasSnapshot(this) || Build.VERSION.SDK_INT < 28) { callback.onSuccess(null); return }
        val intent = Intent(this, CredentialActivity::class.java).setAction("fill:${UUID.randomUUID()}")
            .putExtra("password", form.password.id).putExtra("username", form.username?.id)
            .putExtra("confirmations", ArrayList(form.confirmations.map { it.id }))
            .putExtra("usernameValue", form.username?.value ?: "")
            .putExtra("generate", form.password.newPassword).putExtra("domain", form.password.domain).putExtra("package", form.packageName)
        val pending = PendingIntent.getActivity(this, request.id, intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE)
        val title = if (form.password.newPassword) "Generate password with Dovo Pass" else "Unlock Dovo Pass"
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply { setTextViewText(android.R.id.text1, title) }
        val ids = (form.confirmations.map { it.id } + listOfNotNull(form.username?.id)).toTypedArray()
        val response = FillResponse.Builder().setSaveInfo(saveInfo(form))
        val spec = if (Build.VERSION.SDK_INT >= 30) request.inlineSuggestionsRequest?.inlinePresentationSpecs?.firstOrNull {
            UiVersions.getVersions(it.style).contains(UiVersions.INLINE_UI_VERSION_1)
        } else null
        if (Build.VERSION.SDK_INT >= 30 && spec != null) {
            val attribution = PendingIntent.getActivity(this, 0, Intent(this, com.dovocode.pass.MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
            val content = InlineSuggestionUi.newContentBuilder(attribution).setTitle(title).build()
            response.setAuthentication(ids, pending.intentSender, presentation, InlinePresentation(content.slice, spec, false))
        } else response.setAuthentication(ids, pending.intentSender, presentation)
        if (!cancellationSignal.isCanceled) callback.onSuccess(response.build())
    }
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        if (Build.VERSION.SDK_INT < 28) { callback.onFailure("Verified password saving requires Android 9 or later."); return }
        val form = request.fillContexts.asReversed().firstNotNullOfOrNull { DovoAutofillFields.read(it.structure, saving = true) }
        val password = form?.password?.value
        if (form == null || password.isNullOrEmpty() || password.length > 100_000) { callback.onFailure("The app did not provide a password to save."); return }
        val intent = Intent(this, CredentialActivity::class.java).setAction("save:${UUID.randomUUID()}")
            .putExtra("passwordValue", password).putExtra("usernameValue", form.username?.value ?: "")
            .putExtra("domain", form.password.domain).putExtra("package", form.packageName)
        // One use, immutable, explicit destination: the requesting app cannot
        // replace the website, package or password after system consent.
        val pending = PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE)
        callback.onSuccess(pending.intentSender)
    }
    companion object {
        fun saveInfo(form: DovoAutofillFields.Form): SaveInfo {
            val builder = SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, arrayOf(form.password.id))
            form.username?.let { builder.setOptionalIds(arrayOf(it.id)) }
            return builder.build()
        }
    }
}
