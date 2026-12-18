#if canImport(UIKit)

    import Combine
    import Foundation
    import UIKit

    /// Seals a ``PreludeAuthClient`` after `threshold` seconds in the
    /// background and lifts the seal once presence is proven.
    ///
    /// `.inactive` is ignored: the Face ID sheet makes the app
    /// inactive, so sealing on it would re-lock during unlock.
    /// Calling ``PreludeAuthClient/seal()`` directly bypasses
    /// ``isLocked``.
    public final class PreludeIdleLock: ObservableObject, @unchecked Sendable {
        public static let defaultMaxAttempts = 5

        @Published public private(set) var isLocked = false

        /// Whether the lock is armed: a passcode is set, or biometrics
        /// alone (``enableBiometrics(withoutPasscode:)``). Show set-up
        /// while `false`.
        @Published public private(set) var isEnabled: Bool

        @Published public private(set) var isBiometricsEnabled: Bool

        /// Biometrics are the only way in; show no passcode field. Stays
        /// `true` when the biometric key is lost to a changed
        /// enrollment: the lock stays on and
        /// ``unlockWithBiometrics()`` throws `lockedOut`.
        @Published public private(set) var isBiometricsOnly: Bool

        private let client: PreludeAuthClient
        private let store: AppLockStore
        private let unlockReason: String
        private let lockOnStart: Bool
        private let mutex = NSLock()
        private var policy: IdleLockPolicy
        private var observers: [NSObjectProtocol] = []

        /// `lockOnStart` seals in ``start()`` so relaunching is not a
        /// way past the lock; pass `false` when rebuilding mid-session.
        public convenience init(
            client: PreludeAuthClient,
            threshold: TimeInterval,
            unlockReason: String = "Unlock to continue",
            lockOnStart: Bool = true,
            maxAttempts: Int = PreludeIdleLock.defaultMaxAttempts
        ) {
            self.init(
                client: client,
                store: AppLockStore(domain: client.domain, maxAttempts: maxAttempts),
                threshold: threshold,
                unlockReason: unlockReason,
                lockOnStart: lockOnStart
            )
        }

        /// Test-only init that takes an injected store.
        init(
            client: PreludeAuthClient,
            store: AppLockStore,
            threshold: TimeInterval,
            unlockReason: String = "Unlock to continue",
            lockOnStart: Bool = true
        ) {
            self.client = client
            self.unlockReason = unlockReason
            self.lockOnStart = lockOnStart
            self.store = store
            let flags = store.flags()
            isEnabled = flags.isEnabled
            isBiometricsEnabled = flags.isBiometricsEnabled
            isBiometricsOnly = flags.isBiometricsOnly
            policy = IdleLockPolicy(threshold: threshold)
        }

        deinit {
            for observer in observers {
                NotificationCenter.default.removeObserver(observer)
            }
        }

        // MARK: - Enrollment

        /// Also drops the biometric shortcut, armed against the old one,
        /// and leaves biometrics-only mode. Throws `sessionLocked`
        /// while locked: a new credential set then would be a way past
        /// the lock.
        @MainActor
        public func setPasscode(_ passcode: String) throws {
            try requireUnlocked()
            defer { refresh() }
            try store.setPasscode(passcode)
        }

        public var isBiometricsAvailable: Bool {
            store.isBiometricsAvailable
        }

        /// Arms biometrics. Without a passcode this throws, so there is
        /// always a way in, unless `withoutPasscode` is `true`:
        /// biometrics then become the only way in. A changed enrollment
        /// (a fingerprint or face added or removed) then makes
        /// ``unlockWithBiometrics()`` throw `lockedOut`, and the user
        /// must sign in again. With a passcode set, `withoutPasscode`
        /// changes nothing. Throws `sessionLocked` while locked.
        @MainActor
        public func enableBiometrics(withoutPasscode: Bool = false) throws {
            try requireUnlocked()
            defer { refresh() }
            try store.enableBiometrics(withoutPasscode: withoutPasscode)
        }

        /// In biometrics-only mode this turns the lock off. Does
        /// nothing while locked or while the client is sealed, and
        /// then returns `false`.
        @MainActor
        @discardableResult
        public func disableBiometrics() -> Bool {
            guard (try? requireUnlocked()) != nil else {
                return false
            }
            store.disableBiometrics()
            refresh()
            return true
        }

        /// Call on sign-out, after the session is gone: this forgets
        /// every credential but does not lift a seal.
        @MainActor
        public func disable() {
            store.clear()
            refresh()
            isLocked = false
        }

        /// The client's seal counts too: a lock rebuilt over a sealed
        /// client starts with `isLocked` false.
        @MainActor
        private func requireUnlocked() throws {
            if isLocked || client.isSealedNow {
                throw PreludeAuthError.sessionLocked("Unlock the session before changing the lock")
            }
        }

        /// Assigns only what changed: `@Published` emits on every set.
        @MainActor
        private func refresh() {
            let flags = store.flags()
            if isEnabled != flags.isEnabled {
                isEnabled = flags.isEnabled
            }
            if isBiometricsEnabled != flags.isBiometricsEnabled {
                isBiometricsEnabled = flags.isBiometricsEnabled
            }
            if isBiometricsOnly != flags.isBiometricsOnly {
                isBiometricsOnly = flags.isBiometricsOnly
            }
        }

        // MARK: - Observing

        /// Start observing. Idempotent.
        public func start() {
            mutex.lock()
            let alreadyStarted = !observers.isEmpty
            if observers.isEmpty {
                // `queue: nil` delivers on the posting thread, so the
                // timestamp lands before the app suspends.
                let center = NotificationCenter.default
                observers = [
                    center.addObserver(
                        forName: UIApplication.didEnterBackgroundNotification,
                        object: nil,
                        queue: nil
                    ) { [weak self] _ in
                        self?.markBackgrounded()
                    },
                    center.addObserver(
                        forName: UIApplication.willEnterForegroundNotification,
                        object: nil,
                        queue: nil
                    ) { [weak self] _ in
                        self?.sealIfIdle()
                    },
                ]
            }
            mutex.unlock()

            guard !alreadyStarted, lockOnStart, isEnabled else {
                return
            }
            sealPublishingFirst()
        }

        public func stop() {
            mutex.lock()
            defer { mutex.unlock() }
            for observer in observers {
                NotificationCenter.default.removeObserver(observer)
            }
            observers = []
        }

        // MARK: - Locking

        /// Lock now. Does nothing when signed out or with no
        /// credential armed; there would be no way back in.
        @MainActor
        public func lock() async {
            guard isEnabled else {
                return
            }
            isLocked = await client.seal()
        }

        /// Throws `invalidPasscode` while attempts remain and
        /// `lockedOut` once they are spent.
        public func unlock(passcode: String) async throws {
            let store = store
            try await Task.detached { try store.verify(passcode: passcode) }.value
            await lift()
        }

        /// Throws `lockUnavailable` when no shortcut is armed, or on a
        /// cancel, a failed match or a biometric lockout; the user can
        /// retry. In biometrics-only mode, throws `lockedOut` when the
        /// key is gone or biometrics changed: sign the user out.
        public func unlockWithBiometrics() async throws {
            let store = store
            let reason = unlockReason
            // The read blocks its thread while the sheet is up.
            try await Task.detached { try store.verifyBiometrics(reason: reason) }.value
            await lift()
        }

        private func lift() async {
            await client.unseal()
            await MainActor.run { self.isLocked = false }
        }

        /// Drop the lock without authenticating; for use after sign-out.
        @MainActor
        public func clear() {
            isLocked = false
        }

        // MARK: - Private

        private func markBackgrounded() {
            mutex.lock()
            defer { mutex.unlock() }
            policy.markBackgrounded()
        }

        private func sealIfIdle() {
            mutex.lock()
            let idle = policy.shouldSealOnForeground()
            mutex.unlock()

            guard idle, isEnabled else {
                return
            }

            sealPublishingFirst()
        }

        /// Published before the app draws, so no view reads session
        /// state unlocked. Withdrawn if there was nothing to seal.
        private func sealPublishingFirst() {
            if Thread.isMainThread {
                isLocked = true
            }
            Task { @MainActor [weak self, client] in
                let sealed = await client.seal()
                self?.isLocked = sealed
            }
        }
    }

#endif
