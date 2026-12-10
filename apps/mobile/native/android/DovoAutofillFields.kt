package com.dovocode.pass.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.view.autofill.AutofillId

object DovoAutofillFields {
    data class Field(val id: AutofillId, val domain: String?, val scheme: String?, val value: String?, val newPassword: Boolean, val focused: Boolean, val group: String)
    data class Form(val packageName: String, val password: Field, val username: Field?, val confirmations: List<Field>)
    fun read(structure: AssistStructure, saving: Boolean = false): Form? {
        val passwords = mutableListOf<Field>()
        val usernames = mutableListOf<Field>()
        fun visit(node: AssistStructure.ViewNode, inheritedDomain: String?, inheritedScheme: String?, parentGroup: String, path: String) {
            val domain = node.webDomain ?: inheritedDomain
            val scheme = if (node.webDomain != null && Build.VERSION.SDK_INT >= 28) node.webScheme else inheritedScheme
            val html = node.htmlInfo
            val attributes = html?.attributes?.associate { it.first.lowercase() to it.second } ?: emptyMap()
            val autocomplete = attributes["autocomplete"]?.lowercase()?.split(Regex("\\s+")) ?: emptyList()
            val hints = (node.autofillHints?.toList() ?: emptyList()) + autocomplete.map {
                when (it) { "new-password" -> "newPassword"; "current-password" -> "password"; else -> it }
            }
            val group = if (html?.tag?.equals("form", true) == true) path else parentGroup
            val type = node.inputType and 0xfff
            val id = node.autofillId
            if (id != null && node.visibility == android.view.View.VISIBLE) {
                val value = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()
                val field = Field(id, domain, scheme, value, "newPassword" in hints, node.isFocused, group)
                if (hints.any { it == "password" || it == "newPassword" } || attributes["type"] == "password" || type in listOf(129, 225, 18)) passwords.add(field)
                else if (hints.any { it == "username" || it == "newUsername" || it == "emailAddress" } || attributes["type"] == "email" || type == 33) usernames.add(field)
            }
            for (i in 0 until node.childCount) visit(node.getChildAt(i), domain, scheme, group, "$path/$i")
        }
        for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode, null, null, "$i", "$i")
        val focus = (passwords + usernames).firstOrNull { it.focused }
        val candidates = if (focus != null) passwords.filter { it.group == focus.group } else passwords
        val password = (if (!saving) candidates.firstOrNull { it.focused } else null)
            ?: candidates.firstOrNull { it.newPassword }
            ?: candidates.singleOrNull() ?: return null
        if (focus == null && candidates.map { it.group }.distinct().size > 1) return null
        if (password.domain != null && password.scheme != "https") return null
        val username = usernames.firstOrNull { it.group == password.group && it.domain == password.domain && it.scheme == password.scheme }
        val confirmations = if (password.newPassword) passwords.filter { it.newPassword && it.group == password.group && it.domain == password.domain && it.scheme == password.scheme } else listOf(password)
        return Form(structure.activityComponent.packageName, password, username, confirmations)
    }
}
