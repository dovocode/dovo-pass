import AuthenticationServices
import Foundation
import React
import UIKit
import LocalAuthentication

@objc(DovoAutofill)
class DovoAutofill: NSObject {
    private let queue = DispatchQueue(label: "com.dovocode.pass.system-credentials")
    @objc static func requiresMainQueueSetup() -> Bool { false }

    @objc(beginRefresh:rejecter:)
    func beginRefresh(_ resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        queue.async {
            do {
                if try !CredentialSnapshot.exists() { resolve("none"); return }
                let context = LAContext()
                context.localizedReason = "Refresh Dovo Pass system credentials"
                defer { context.invalidate() }
                resolve(try CredentialSnapshot.read(context: context).id)
            } catch { reject("AUTOFILL", error.localizedDescription, error) }
        }
    }

    @objc(save:expected:resolver:rejecter:)
    func save(_ value: String, expected: String, resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        queue.async {
            do {
                let snapshot = try CredentialSnapshot.parse(Data(value.utf8))
                if expected == "none" {
                    // An insert must fail if another provider/app has enrolled in the meantime.
                    try CredentialSnapshot.insert(snapshot)
                } else {
                    let context = LAContext()
                    context.localizedReason = "Update Dovo Pass system credentials"
                    defer { context.invalidate() }
                    try CredentialSnapshot.replace(snapshot, expectedId: expected, context: context)
                }
                snapshot.updateIndex { success, error in
                    if success { resolve(nil) }
                    else { reject("AUTOFILL", error?.localizedDescription ?? "Enable Dovo Pass in Password AutoFill settings, then update system credentials again.", error) }
                }
            } catch { reject("AUTOFILL", error.localizedDescription, error) }
        }
    }

    @objc(status:rejecter:)
    func status(_ resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        ASCredentialIdentityStore.shared.getState { state in
            do {
                resolve(["passwordsEnabled": state.isEnabled, "passkeysEnabled": state.isEnabled,
                         "passkeysAvailable": { if #available(iOS 17.0, *) { return true }; return false }(), "configured": try CredentialSnapshot.exists()])
            } catch { reject("AUTOFILL", error.localizedDescription, error) }
        }
    }

    @objc(openSettings:resolver:rejecter:)
    func openSettings(_ kind: String, resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        DispatchQueue.main.async {
            if #available(iOS 18.0, *) {
                ASSettingsHelper.requestToTurnOnCredentialProviderExtension { _ in resolve(nil) }
            } else if #available(iOS 17.0, *) {
                ASSettingsHelper.openCredentialProviderAppSettings { error in
                    if let error = error { reject("SETTINGS", error.localizedDescription, error) }
                    else { resolve(nil) }
                }
            } else {
                reject("SETTINGS", "Dovo Pass system credentials require iOS 17 or later. Open Settings > Passwords > AutoFill to manage providers.", nil)
            }
        }
    }

    @objc(clear:rejecter:)
    func clear(_ resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        queue.async {
            do {
                try CredentialSnapshot.clear()
                ASCredentialIdentityStore.shared.removeAllCredentialIdentities { success, error in
                    if success { resolve(nil) }
                    else { reject("AUTOFILL", error?.localizedDescription, error) }
                }
            } catch { reject("AUTOFILL", error.localizedDescription, error) }
        }
    }
}
