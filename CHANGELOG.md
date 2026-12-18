# Changelog

Notable changes to `PreludeAuth` (the Prelude Apple Auth SDK).

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.11.0] - 2026-12-18

### Added
- Biometrics-only idle lock, opt-in:
  `PreludeIdleLock.enableBiometrics(withoutPasscode: true)` arms
  Face ID or Touch ID as the only way in, with no app passcode. A
  device-only marker keeps the lock on even when the biometric key
  cannot be read. When the enrolled faces or fingers change,
  `unlockWithBiometrics()` throws `.lockedOut`: sign the user out.
  A cancel, a failed match or a biometric lockout throws
  `.lockUnavailable` and can be retried. `enableBiometrics()` with no
  argument still needs a passcode.
- `PreludeIdleLock.isBiometricsOnly`.

### Changed
- `PreludeIdleLock.isEnabled` is `true` when a passcode is set or
  biometrics-only mode is on.
- While the lock is locked, `setPasscode(_:)` and
  `enableBiometrics(withoutPasscode:)` throw `.sessionLocked`, and
  `disableBiometrics()` does nothing. Before, they changed the
  credentials while locked.

## [0.10.1] - 2026-11-29

### Added
- `PreludeAuthError.invalidDeviceProof` for the server code
  `invalid_device_proof`. Step-up returns it when the device proof does
  not match the device key of the session, for example after
  `resetDeviceKey()`. Sign the user in again. Before, this code was
  `.unauthorized`.

### Changed
- Source-breaking for Swift code that switches exhaustively over
  `PreludeAuthError`: add the new case or a `default`.

## [0.10.0] - 2026-11-27

### Added
- Device key. The SDK creates one key per app install in the Secure
  Enclave (a software Keychain key where none is available) and keeps it after
  `logout()`. `/login/finalize` and step-up requests carry a proof
  signed by this key, and your backend gets its ID as `device_key_id`.
- `resetDeviceKey()` deletes the device key, so the next sign-in gives
  a new `device_key_id`.

## [0.9.0] - 2026-11-17

### Changed
- `PreludeSignalsAdapter(sdkKey:)`: the key is optional. Without it,
  the adapter reads `PreludeSDKKey` from the app's `Info.plist`. With
  no key in either place it does nothing.
- `PreludeAuthClient` uses a `PreludeSignalsAdapter` when no
  `signalsDispatcher` is passed. An app that has the `Info.plist` key
  sends signals with unauthenticated logins without more code.
- A signals dispatch through `PreludeSignalsAdapter` is limited to its
  timeout (5 seconds by default). A late or failed dispatch does not
  block the login.
- The package accepts newer patch releases of the Prelude Apple SDK
  instead of one exact version.

### Fixed
- Session lost until the next launch when the first Keychain read
  failed, for example when the app started before the first unlock
  after a reboot. `profile`, `accessToken` and `sessionID` returned
  `nil` although the session was still stored. The access token is
  now read on first use, and a failed read is tried again.
- `registerPasskey(_:)` and `deletePasskey(_:)` threw when the
  refresh that follows them failed, although the passkey change had
  already succeeded on the server. That refresh is now best-effort.
- Idle lock on launch. `start()` set `isLocked` a moment after it
  returned, so the app could draw one unlocked frame. When called on
  the main thread, `isLocked` is now `true` before `start()` returns.
- A 401 on a protected call no longer expires an access token that a
  concurrent call has just refreshed, so concurrent 401s cost one
  refresh instead of several.

## [0.8.1] - 2026-11-12

### Fixed
- Idle lock on the iOS Simulator. `setPasscode(_:)` always failed
  there with `lockUnavailable` ("This device cannot bind an
  application password"), because the Simulator has no Keychain
  application passwords. On the Simulator the passcode is now checked
  against a salted digest in the Keychain. Devices keep the
  application password, so nothing changes on a device.

## [0.8.0] - 2026-10-16

### Added
- Idle lock. `PreludeIdleLock` locks the app after `threshold`
  seconds in the background, and the user unlocks it offline with an
  app passcode or, optionally, Face ID / Touch ID. Locking seals the
  client, so the session stays unusable until unlock. `isLocked`
  drives the lock screen; `setPasscode(_:)`, `enableBiometrics()` /
  `disableBiometrics()`, `unlock(passcode:)`,
  `unlockWithBiometrics()`, `lock()` and `disable()` manage it. Wrong
  passcodes are capped at `maxAttempts` (default 5). By default the
  lock also engages on launch, so relaunching does not skip it.
  Requires UIKit; biometrics needs `NSFaceIDUsageDescription` in the
  app's Info.plist.
- `PreludeAuthClient.seal()`, `unseal()` and `isSealed`. A sealed
  client hides the profile and access token, and every protected call
  and refresh throws `sessionLocked`. `unseal()` restores the token
  from the Keychain without a network call. Apps that never call
  `seal()` see no change.
- `PreludeAuthClient.domain`, the Keychain partition key of the
  client.
- `sessionLocked`, `lockUnavailable`, `invalidPasscode`, and
  `lockedOut` errors. Sign the user out on `lockedOut`.

### Changed
- `inactive_user`, returned when a deactivated user logs in, now maps
  to `PreludeAuthError.forbidden` instead of `generic`.

## [0.7.0] - 2026-08-28

### Added
- Passkeys. `registerPasskey(_:)` creates a credential for the
  signed-in user (requires a session holding `prld:passkey:write`,
  granted via step-up), `loginWithPasskey(_:)` signs in without a
  password or OTP (with optional autofill presentation), and
  `listPasskeys()` / `renamePasskey(_:nickname:)` /
  `deletePasskey(_:)` manage credentials.
  `continueStepUpWithPasskey(_:)` advances a `verify_passkey`
  step-up by asserting a passkey. Requires iOS 16 and the
  `webcredentials` associated-domains entitlement for the app's
  relying-party domain.
- `passkeyRegistrationFailed`, `passkeyStepUnavailable`,
  `passkeyNotConfigured`, and `passkeyNotSupported` errors covering
  the new ceremonies. `passkeyNotSupported` is thrown on iOS 15.
- `PreludeAuthError.noLoginConfig` (`no_login_config`), returned when starting an OTP login
  while the app has no login configuration accepting the
  identifier's channel. Create one via the Auth Management API.
- `PreludeAuthError.passwordNotSet` (`password_not_set`), returned
  when the user exists but has no password credential. Recover via a
  password reset rather than retrying the password.

### Changed
- **Breaking:** `MigrateOptions.token` is now a `RedactedString`, so
  the options struct is safe to log. `MigrateOptions(token:)` still
  takes a `String`; read the value back through `token.value`.
- A malformed cached access token now surfaces as
  `generic(code: "invalid_access_token")` from `checkOTP`,
  `loginWithPassword`, and `migrate(_:)`, rather than the misleading
  `invalidChallengeToken`. Login validates the token before
  persisting it, so a bad one is never cached.

### Fixed
- `migrate(_:)` captures the session epoch before its first hop, so a
  `logout()` racing the exchange wins and nothing is persisted.

## [0.6.0] - 2026-06-26

### Added
- `checkOAuthEmailOTP(_:resuming:)` completes an OAuth login when the
  provider's email must be verified, alongside the value-typed
  `OAuthEmailChallenge` handle it consumes. The handle's verification
  token is redacted from every textual surface.

### Changed
- OAuth logins that require email verification now return an
  `OAuthEmailChallenge` from `.otpRequired` instead of a raw challenge
  token. The handle carries its own verification token rather than
  relying on a shared cookie, so concurrent logins stay isolated.

## [0.5.0] - 2026-06-16

### Added
- Social login. New `PreludeAuthSocial` product with
  `loginWithOAuth(_:)`, which presents the provider in a system
  web authentication session. The core product gains
  `initiateOAuthLogin(_:)` / `finalizeOAuthLogin(_:challengeToken:)`
  for apps that present the web session themselves. An unverified
  provider email returns `.otpRequired` and completes through the
  existing OTP check.
- `cancelled` error, thrown when the person dismisses the web
  authentication session.
- `samlLoginRequired` error, plus typed mapping of SAML connection
  states to `notFound` / `forbidden` that previously fell through
  to `generic`.

### Changed
- Every request now carries a stable per-install `X-Device-Id`.
  The id is created lazily and persisted in the Keychain
  (device-only, excluded from iCloud and backups), so a restored
  device gets a fresh id.
- Re-login forwards the prior session's refresh token on
  `login/finalize` so the server can revoke the old session
  instead of leaving it dangling. A first login sends no such
  header.

## [0.4.0] - 2026-05-29

### Added
- `canChangePassword()` — returns `true` if the refreshed
  access token's `scope` includes `prld:pwd:write`.

### Changed
- Signals dispatch is now best-effort; failures no longer block
  auth calls. `CancellationError` still propagates.

### Fixed
- DPoP proofs adjust `iat` by per-domain clock skew learned from
  the server `Date:` header, with one retry on
  `invalid_dpop_proof`. Skew is persisted in the Keychain and
  wiped on logout.
- `profile` / `accessToken` are race-safe against a concurrent
  `invalidateCache`.
- No redundant refresh when a 401 races another caller's
  refresh.

## [0.3.0] - 2026-05-18

### Changed
- **Renamed module:** `PreludeSession` is now `PreludeAuth`.
  The Swift module, public client type (`PreludeSessionClient`
  → `PreludeAuthClient`), error type (`PreludeSessionError` →
  `PreludeAuthError`), and SwiftPM product all change name.
  Update `import PreludeSession` to `import PreludeAuth` and
  the package dependency URL accordingly.
- **Renamed internal storage namespaces:** Keychain service
  names and DPoP key tags moved from `so.prelude.session.*` to
  `so.prelude.auth.*` (access tokens, refresh tokens, DPoP
  nonces, DPoP keypair tags).

### Fixed
- Seven backend error codes that previously fell through to
  `.generic(code:message:)` are now mapped to their typed cases:
  `use_dpop_nonce` → `.unauthorized`; `invalid_verify_configuration`,
  `suspended_account`, `invalid_api_key`,
  `email_verification_not_allowed` → `.forbidden`;
  `email_domain_not_verified`, `insufficient_balance` →
  `.badRequest`.

## [0.2.0] - 2026-05-09

### Added
- `listSessions(_:)` and `revokeSessions(_:)` for managing the user's active sessions, with `RevokeTarget.all`, `.others`, `.mine`, and `.session(id:)`.
- `sendStepUpOTP(_:)` — caller-driven OTP delivery for step-up flows.
- `migrate(_:)` — exchange a legacy bearer token for a Prelude session via PKCE-bound `/migration` ⇒ `/login/finalize`.
- `activeStepUp` accessor on `PreludeAuthClient` so callers can observe an in-flight challenge without holding it themselves.
- `PreludeAuthClient.validate(password:against:)` static helper for pure local password classification (no network call).
- `requestStepUp(scope:metadata:)` accepts an optional `[String: String]` metadata bag forwarded to the server's step-up audit hook.
- New typed errors: `expiredChallengeToken`, `tokenReused`, `notFound`, `conflict`.
- Request bodies carrying secrets (password, OTP code, migration token, step-up code) now redact plaintext from `description` / `debugDescription` / `Mirror`.
- Expanded test coverage across login, refresh, logout, step-up, sessions, migration, error mapping, and DPoP flows.

### Changed
- **Behavior change:** `requestStepUp(scope:)` and `submitStepUpOTP(_:code:)` no longer auto-fire `POST /otp`. Callers must invoke `sendStepUpOTP(_:)` explicitly.
- `logout()` now wipes domain-scoped HTTP cookies alongside Keychain credentials.
- `logout()` signs `/revoke` from a pre-wipe credential snapshot; signing failures degrade gracefully so the local logout always lands.
- `revokeSessions` and `logout` bump the session epoch after the local wipe so a racing refresh cannot resurrect stores that were just emptied.
- `changePassword` clears the active step-up handle on every outcome.

### Fixed
- DPoP `htu` now canonicalizes scheme and host to lowercase (RFC 3986), preventing proof mismatch on mixed-case base URLs.
- `refreshAfterStepUp` invalidates the access-token cache before draining any in-flight refresh, eliminating a narrow window where a concurrent `refresh()` could double-spend the refresh token.
- `revokeSessions` rejects empty / whitespace-only session ids with a typed configuration error instead of relying on a server 400.
- Server 5xx errors now surface as `PreludeAuthError.internalServerError` (the backend emits code `internal`; the SDK previously expected `internal_server_error` and fell through to `.generic`).
- Decoded session payloads are now immutable.

## [0.1.0] - 2026-04-29

Initial release.

### Added
- Email OTP login: `startOTPLogin`, `resendOTP`, `checkOTP`.
- Email and password login: `loginWithPassword`.
- Password validation against the project policy: `passwordCompliancy()` and `validatePassword(_:)`.
- Session lifecycle: `refresh()`, `logout()`.
- Session inspection: `profile`, `accessToken`.
- Automatic access-token refresh on protected requests.
- Optional `PreludeSignalsAdapter` integration to attach a Prelude `dispatch_id` to login calls.

### Requirements
- iOS 15+
- Swift 5.7+ tools, Swift 5.10+ compiler
