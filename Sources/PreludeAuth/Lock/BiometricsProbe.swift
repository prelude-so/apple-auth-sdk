import Foundation
import LocalAuthentication

/// What the device can do with biometrics right now.
enum BiometricsStatus: Equatable {
    /// Enrolled and usable. `domainState` changes whenever the
    /// enrolled set changes; `nil` when the system gives none.
    case available(domainState: Data?)
    /// Too many failed matches; the device passcode clears it.
    case lockout
    /// No biometrics enrolled, or no device passcode (which removes
    /// them). A key armed for the old enrollment can never open.
    case notEnrolled
    /// Anything else, such as Face ID turned off for the app.
    case unavailable
}

protocol BiometricsProbe: Sendable {
    func status() -> BiometricsStatus
}

struct SystemBiometricsProbe: BiometricsProbe {
    func status() -> BiometricsStatus {
        let context = LAContext()
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            return .available(domainState: context.evaluatedPolicyDomainState)
        }
        guard let error, error.domain == LAError.errorDomain else {
            return .unavailable
        }
        switch LAError.Code(rawValue: error.code) {
        case .biometryLockout:
            return .lockout
        case .biometryNotEnrolled, .passcodeNotSet:
            return .notEnrolled
        default:
            return .unavailable
        }
    }
}
