package com.dovocode.pass.autofill
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
object DovoAutofillStore {
 private const val ALIAS="dovo-pass-autofill-v1"
 private fun key():SecretKey {
  val store=KeyStore.getInstance("AndroidKeyStore").apply{load(null)}
  (store.getKey(ALIAS,null) as? SecretKey)?.let{return it}
  return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore").apply{
   val builder=KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setUserAuthenticationRequired(true)
   if(Build.VERSION.SDK_INT>=30) builder.setUserAuthenticationParameters(60,KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
   else builder.setUserAuthenticationValidityDurationSeconds(60)
   init(builder.build())
  }.generateKey()
 }
 @Synchronized fun save(context:Context,value:String){
  require(value.toByteArray(Charsets.UTF_8).size <= 4 * 1024 * 1024) {"System credentials are too large."}
  val cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key())
  val bytes=value.toByteArray(Charsets.UTF_8)
  try{val encrypted=cipher.doFinal(bytes);context.getSharedPreferences(ALIAS,Context.MODE_PRIVATE).edit().putString("snapshot",Base64.encodeToString(cipher.iv+encrypted,Base64.NO_WRAP)).commit().also{check(it){"Could not store autofill snapshot"}}}finally{bytes.fill(0)}
 }
 @Synchronized fun read(context:Context):String {
  val value=context.getSharedPreferences(ALIAS,Context.MODE_PRIVATE).getString("snapshot",null)?:return "[]"
  val data=Base64.decode(value,Base64.NO_WRAP);val cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(),GCMParameterSpec(128,data.copyOfRange(0,12)))
  val bytes=cipher.doFinal(data.copyOfRange(12,data.size));return try{String(bytes,Charsets.UTF_8)}finally{bytes.fill(0)}
 }
 fun hasSnapshot(context:Context)=context.getSharedPreferences(ALIAS,Context.MODE_PRIVATE).contains("snapshot")
 @Synchronized fun replace(context:Context,expectedId:String,value:String){
  check(DovoCredentialSnapshot.read(context).optString("id")==expectedId){"System credentials changed. Try again."}
  save(context,value)
 }
 @Synchronized fun clear(context:Context){check(context.getSharedPreferences(ALIAS,Context.MODE_PRIVATE).edit().clear().commit());KeyStore.getInstance("AndroidKeyStore").apply{load(null);deleteEntry(ALIAS)}}
}
