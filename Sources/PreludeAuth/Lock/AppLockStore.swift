import Foundation
import LocalAuthentication
import Security

/// App-lock credentials: a passcode and an optional biometric
/// shortcut, or biometrics alone. A ``PasscodeBinding`` ties the
/// passcode to its Keychain item. Attempts are counted here because a
/// short passcode has no hardware rate limit.
///
/// Biometrics-only mode keeps a marker item next to the biometric
/// key. The marker has no biometric protection, so a changed
/// enrollment, which makes the key unreadable, leaves it in place:
/// the lock stays on and the unlock throws `lockedOut`.
struct AppLockStore {
    static let defaultMaxAttempts = 5

    private static let passcodeService = "so.prelude.auth.lock.passcode"
    private static let biometricService = "so.prelude.auth.lock.biometric"
    private static let attemptService = "so.prelude.auth.lock.attempts"
    private static let biometricsOnlyService = "so.prelude.auth.lock.biometrics-only"

    let domain: String
    let maxAttempts: Int
    private let keychain: KeychainBackend
    private let binding: PasscodeBinding
    private let biometrics: BiometricsProbe

    init(
        domain: String,
        maxAttempts: Int = Self.defaultMaxAttempts,
        keychain: KeychainBackend = DefaultKeychainBackend(),
        binding: PasscodeBinding = PasscodeBindingFactory.makeDefault(),
        biometrics: BiometricsProbe = SystemBiometricsProbe()
    ) {
        self.domain = domain
        self.maxAttempts = maxAttempts
        self.keychain = keychain
        self.binding = binding
        self.biometrics = biometrics
    }

    /// A passcode is set, or biometrics alone are armed.
    var isEnabled: Bool {
        flags().isEnabled
    }

    /// Reads each credential once.
    func flags() -> LockFlags {
        LockFlags(
            hasPasscode: hasPasscode,
            hasMarker: hasBiometricsOnlyMarker,
            isBiometricsEnabled: isBiometricsEnabled
        )
    }

    // MARK: - Passcode

    var hasPasscode: Bool {
        exists(service: Self.passcodeService)
    }

    /// Also drops the biometric shortcut, armed against the old one,
    /// and leaves biometrics-only mode. The key and the marker go only
    /// once the passcode is stored, so a failure leaves biometrics-only
    /// mode working.
    func setPasscode(_ passcode: String) throws {
        guard passcode.count >= 4 else {
            throw PreludeAuthError.invalidPasscode("A passcode needs at least 4 digits")
        }
        let attributes = try query(service: Self.passcodeService).merging(binding.seal(passcode)) { _, new in new }

        // Fallible prep is done; only now replace the old credentials.
        _ = keychain.delete(query(service: Self.passcodeService))

        let status = keychain.add(attributes)
        guard status == errSecSuccess else {
            throw PreludeAuthError.lockUnavailable("Cannot store the passcode (OSStatus \(status))")
        }
        _ = keychain.delete(query(service: Self.biometricService))
        _ = keychain.delete(query(service: Self.biometricsOnlyService))
        resetAttempts()
    }

    /// Throws `invalidPasscode` on a wrong one and `lockedOut` once
    /// the attempts are spent.
    func verify(passcode: String) throws {
        guard hasPasscode else {
            throw PreludeAuthError.lockUnavailable("No passcode is set")
        }
        let spent = try attempts()
        guard spent < maxAttempts else {
            throw PreludeAuthError.lockedOut("Too many attempts")
        }

        var lookup = query(service: Self.passcodeService)
        lookup[kSecReturnData as String] = true
        lookup[kSecMatchLimit as String] = kSecMatchLimitOne

        let opened: Bool
        do {
            opened = try binding.opens(lookup, with: passcode, in: keychain)
        } catch let error as PreludeAuthError {
            throw error
        } catch {
            throw PreludeAuthError.lockUnavailable("Cannot read the passcode item: \(error)")
        }

        guard opened else {
            try setAttempts(spent + 1)
            if spent + 1 >= maxAttempts {
                throw PreludeAuthError.lockedOut("Too many attempts")
            }
            throw PreludeAuthError.invalidPasscode(
                "Wrong passcode — \(maxAttempts - spent - 1) attempts left"
            )
        }
        resetAttempts()
    }

    // MARK: - Biometric shortcut

    var isBiometricsEnabled: Bool {
        exists(service: Self.biometricService)
    }

    var isBiometricsAvailable: Bool {
        if case .available = biometrics.status() {
            return true
        }
        return false
    }

    /// Biometrics are the only way in: the marker is set and there is
    /// no passcode to fall back on.
    var isBiometricsOnly: Bool {
        flags().isBiometricsOnly
    }

    /// Fails closed: a marker the Keychain cannot confirm absent
    /// counts as set.
    private var hasBiometricsOnlyMarker: Bool {
        exists(service: Self.biometricsOnlyService, onError: true)
    }

    /// Without a passcode this throws, so there is always a way in,
    /// unless `withoutPasscode` is set: biometrics then become the
    /// only way in, and a changed enrollment means signing in again.
    /// With a passcode set, `withoutPasscode` changes nothing.
    func enableBiometrics(withoutPasscode: Bool = false) throws {
        let biometricsOnly = !hasPasscode
        guard !biometricsOnly || withoutPasscode else {
            throw PreludeAuthError.lockUnavailable("Set a passcode before enabling biometrics")
        }
        guard case let .available(domainState) = biometrics.status() else {
            throw PreludeAuthError.lockUnavailable("This device has no enrolled biometrics")
        }
        guard let access = Self.accessControl(.biometryCurrentSet) else {
            throw PreludeAuthError.lockUnavailable("Cannot create the biometric access control")
        }

        // The marker goes in before the key: a crash in between leaves
        // the lock on with no way in, never off.
        var markerAdded = false
        if biometricsOnly {
            markerAdded = try writeBiometricsOnlyMarker(domainState: domainState)
        }

        _ = keychain.delete(query(service: Self.biometricService))
        var attributes = query(service: Self.biometricService)
        attributes[kSecValueData as String] = Self.randomBytes()
        attributes[kSecAttrAccessControl as String] = access

        let status = keychain.add(attributes)
        guard status == errSecSuccess else {
            // Only a marker this call wrote is withdrawn; one already
            // there guards a lock that was on before.
            if markerAdded {
                _ = keychain.delete(query(service: Self.biometricsOnlyService))
            }
            throw PreludeAuthError.lockUnavailable("Cannot store the biometric key (OSStatus \(status))")
        }
    }

    /// Drops the shortcut. In biometrics-only mode this turns the lock
    /// off: the key goes first, so a failure leaves the lock on.
    func disableBiometrics() {
        _ = keychain.delete(query(service: Self.biometricService))
        _ = keychain.delete(query(service: Self.biometricsOnlyService))
    }

    /// Blocks while the system sheet is up; keep off the main actor.
    ///
    /// In biometrics-only mode a key that is gone or was armed for
    /// another enrollment throws `lockedOut`: nothing else can open
    /// the lock. A cancel, a failed match or a biometric lockout
    /// throws `lockUnavailable` and can be retried. Nothing is
    /// deleted here.
    func verifyBiometrics(reason: String) throws {
        let biometricsOnly = isBiometricsOnly
        var domainState: Data?
        if biometricsOnly {
            domainState = try checkBiometricsOnlyEnrollment()
        } else if !isBiometricsEnabled {
            throw PreludeAuthError.lockUnavailable("The biometric shortcut is not enabled")
        }
        let context = LAContext()
        context.localizedReason = reason

        var lookup = query(service: Self.biometricService)
        lookup[kSecReturnData as String] = true
        lookup[kSecMatchLimit as String] = kSecMatchLimitOne
        lookup[kSecUseAuthenticationContext as String] = context

        let read: CFTypeRef?
        do {
            read = try keychain.copyMatching(lookup)
        } catch {
            if biometricsOnly, Self.isEnrollmentChange(error, from: biometricsOnlyDomainState(), to: domainState) {
                throw PreludeAuthError.lockedOut("Biometrics changed; sign in again")
            }
            throw PreludeAuthError.lockUnavailable("Biometric check was not confirmed")
        }
        guard read != nil else {
            if biometricsOnly {
                throw PreludeAuthError.lockedOut("The biometric key is gone; sign in again")
            }
            throw PreludeAuthError.lockUnavailable("Biometric check was not confirmed")
        }
        resetAttempts()
    }

    // MARK: - Wipe

    /// The marker goes last, so a failure on the way leaves the lock on.
    func clear() {
        _ = keychain.delete(query(service: Self.passcodeService))
        _ = keychain.delete(query(service: Self.biometricService))
        resetAttempts()
        _ = keychain.delete(query(service: Self.biometricsOnlyService))
    }

    // MARK: - Biometrics-only marker

    /// Returns whether the marker is new. The marker holds the
    /// enrollment's domain state, or nothing when the system gave
    /// none. Device-only and readable after the first unlock, so a
    /// launch in the background still sees it.
    private func writeBiometricsOnlyMarker(domainState: Data?) throws -> Bool {
        let data = domainState ?? Data()
        let marker = query(service: Self.biometricsOnlyService)
        if keychain.update(marker, attributesToUpdate: [kSecValueData as String: data]) == errSecSuccess {
            return false
        }
        var attributes = marker
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = keychain.add(attributes)
        guard status == errSecSuccess else {
            throw PreludeAuthError.lockUnavailable("Cannot store the biometrics-only marker (OSStatus \(status))")
        }
        return true
    }

    /// Returns the current domain state. Throws `lockedOut` when the
    /// enrollment or the key is provably gone, and `lockUnavailable`
    /// when biometrics are only out of reach for now (lockout, Face ID
    /// turned off for the app).
    private func checkBiometricsOnlyEnrollment() throws -> Data? {
        let current: Data?
        switch biometrics.status() {
        case let .available(domainState):
            current = domainState
        case .notEnrolled:
            throw PreludeAuthError.lockedOut("Biometrics were removed; sign in again")
        case .lockout:
            throw PreludeAuthError.lockUnavailable("Biometrics are locked; unlock the device and retry")
        case .unavailable:
            throw PreludeAuthError.lockUnavailable("Biometrics are not available right now")
        }
        guard isBiometricsEnabled else {
            throw PreludeAuthError.lockedOut("The biometric key is gone; sign in again")
        }
        return current
    }

    private func biometricsOnlyDomainState() -> Data? {
        var lookup = query(service: Self.biometricsOnlyService)
        lookup[kSecReturnData as String] = true
        lookup[kSecMatchLimit as String] = kSecMatchLimitOne
        return (try? keychain.copyMatching(lookup)) as? Data
    }

    // MARK: - Attempts

    /// Fails closed: an unreadable counter refuses the passcode.
    private func attempts() throws -> Int {
        var lookup = query(service: Self.attemptService)
        lookup[kSecReturnData as String] = true
        lookup[kSecMatchLimit as String] = kSecMatchLimitOne
        guard let item = try keychain.copyMatching(lookup) else {
            return 0
        }
        guard let data = item as? Data,
              let text = String(bytes: data, encoding: .utf8),
              let value = Int(text)
        else {
            throw PreludeAuthError.lockUnavailable("Cannot decode the attempt counter")
        }
        return value
    }

    private func setAttempts(_ value: Int) throws {
        let data = Data(String(value).utf8)
        var attributes = query(service: Self.attemptService)
        if keychain.update(attributes, attributesToUpdate: [kSecValueData as String: data]) == errSecSuccess {
            return
        }
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = keychain.add(attributes)
        guard status == errSecSuccess else {
            throw PreludeAuthError.lockUnavailable("Cannot record the attempt (OSStatus \(status))")
        }
    }

    private func resetAttempts() {
        _ = keychain.delete(query(service: Self.attemptService))
    }

    // MARK: - Keychain helpers

    private func query(service: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: domain,
        ]
    }

    /// Attributes sit outside the access control, so this needs
    /// no passcode or prompt. `onError` is the answer for a failed
    /// lookup other than `errSecInteractionNotAllowed`, which means
    /// the item is there.
    private func exists(service: String, onError: Bool = false) -> Bool {
        var lookup = query(service: service)
        lookup[kSecReturnAttributes as String] = true
        lookup[kSecMatchLimit as String] = kSecMatchLimitOne
        lookup[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
        do {
            return try keychain.copyMatching(lookup) != nil
        } catch let error as DPoPKeyStoreError {
            guard case let .keychainFailure(status) = error else {
                return onError
            }
            return status == errSecInteractionNotAllowed || onError
        } catch {
            return onError
        }
    }

    static func accessControl(_ flags: SecAccessControlCreateFlags) -> SecAccessControl? {
        SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            nil
        )
    }

    /// A changed enrollment can make the Keychain read fail with
    /// `errSecAuthFailed`, the same status as a failed match, so the
    /// domain state saved at arm time tells the two apart. It is only
    /// consulted after a failed read: a key that still opens wins.
    /// A cancel is never an enrollment change.
    static func isEnrollmentChange(_ error: Error, from saved: Data?, to current: Data?) -> Bool {
        if case let .keychainFailure(status)? = error as? DPoPKeyStoreError, status == errSecUserCanceled {
            return false
        }
        guard let saved, !saved.isEmpty, let current else {
            return false
        }
        return saved != current
    }

    static func randomBytes() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) != errSecSuccess {
            bytes = (0 ..< 32).map { _ in UInt8.random(in: .min ... .max) }
        }
        return Data(bytes)
    }
}

/// The lock's state, from one read of each credential.
struct LockFlags: Equatable {
    let hasPasscode: Bool
    let hasMarker: Bool
    let isBiometricsEnabled: Bool

    var isEnabled: Bool {
        hasPasscode || hasMarker
    }

    var isBiometricsOnly: Bool {
        !hasPasscode && hasMarker
    }
}
