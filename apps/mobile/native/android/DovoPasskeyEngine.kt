package com.dovocode.pass.autofill

import org.json.JSONObject

object DovoPasskeyEngine {
    init { System.loadLibrary("dovo_pass_passkeys") }
    @JvmStatic private external fun execute(input: String): String
    fun call(input: JSONObject): JSONObject {
        val result = JSONObject(execute(input.toString()))
        if (result.has("error")) throw IllegalArgumentException(result.getString("error"))
        return result
    }
    fun value(input: JSONObject): JSONObject = call(input).getJSONObject("value")
}
