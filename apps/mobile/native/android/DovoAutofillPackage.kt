package com.dovocode.pass.autofill
import com.facebook.react.ReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.uimanager.ViewManager
class DovoAutofillPackage : ReactPackage {
 override fun createNativeModules(context:ReactApplicationContext):List<NativeModule> = listOf(DovoAutofillModule(context))
 override fun createViewManagers(context:ReactApplicationContext):List<ViewManager<*,*>> = emptyList()
}
