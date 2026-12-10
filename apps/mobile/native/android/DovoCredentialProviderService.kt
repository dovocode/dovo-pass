package com.dovocode.pass.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.provider.*

class DovoCredentialProviderService : CredentialProviderService() {
    private fun pending(action: String): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, DovoPasskeyActivity::class.java).setAction(action),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
    )
    override fun onBeginCreateCredentialRequest(request: BeginCreateCredentialRequest, cancellationSignal: CancellationSignal, callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>) {
        val supported = request.type == PublicKeyCredential.TYPE_PUBLIC_KEY_CREDENTIAL || request.type == PasswordCredential.TYPE_PASSWORD_CREDENTIAL
        val entries = if (supported && DovoAutofillStore.hasSnapshot(this))
            listOf(CreateEntry("Dovo Pass", pending(if (request.type == PasswordCredential.TYPE_PASSWORD_CREDENTIAL) "create-password" else "create"), description = "Unlock and approve saving to your encrypted vault")) else emptyList()
        if (!cancellationSignal.isCanceled) callback.onResult(BeginCreateCredentialResponse(createEntries = entries))
    }
    override fun onBeginGetCredentialRequest(request: BeginGetCredentialRequest, cancellationSignal: CancellationSignal, callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>) {
        val actions = if (request.beginGetCredentialOptions.any { it is BeginGetPublicKeyCredentialOption || it is BeginGetPasswordOption } && DovoAutofillStore.hasSnapshot(this))
            listOf(AuthenticationAction("Unlock Dovo Pass", pending("query"))) else emptyList()
        if (!cancellationSignal.isCanceled) callback.onResult(BeginGetCredentialResponse(authenticationActions = actions))
    }
    override fun onClearCredentialStateRequest(request: ProviderClearCredentialStateRequest, cancellationSignal: CancellationSignal, callback: OutcomeReceiver<Void?, ClearCredentialException>) {
        // This clears a relying app's session preference, not the user's saved vault.
        if (!cancellationSignal.isCanceled) callback.onResult(null)
    }
}
