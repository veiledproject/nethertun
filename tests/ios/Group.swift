import Foundation

/// Returns the path of the folder the app and its extension share, that of
/// the app group their signature names, or an empty path where it names none.
func groupFolder() -> String {
    #if os(macOS)
        // The name starts with the team's identifier, which only the
        // signature holds.
        let key = "com.apple.security.application-groups" as CFString
        let groups = SecTaskCreateFromSelf(nil).flatMap {
            SecTaskCopyValueForEntitlement($0, key, nil) as? [String]
        }
        let group = groups?.first ?? ""
    #else
        var app = Bundle.main.bundleIdentifier ?? ""
        if app.hasSuffix(".tunnel") { app.removeLast(".tunnel".count) }
        let group = "group.\(app)"
    #endif
    return FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: group)?.path ?? ""
}
