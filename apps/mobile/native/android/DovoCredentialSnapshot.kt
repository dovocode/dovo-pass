package com.dovocode.pass.autofill

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

object DovoCredentialSnapshot {
    fun parse(value: String): JSONObject = if (value.trimStart().startsWith("["))
        JSONObject().put("version", 1).put("passwords", JSONArray(value)).put("passkeys", JSONArray())
        else JSONObject(value).also { require(it.getInt("version") == 2) { "Refresh system credentials in Dovo Pass." } }
    fun read(context: Context): JSONObject = parse(DovoAutofillStore.read(context))
    fun passwords(value: String): JSONArray = parse(value).getJSONArray("passwords")
}
