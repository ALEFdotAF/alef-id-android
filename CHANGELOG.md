# Changelog

All notable changes to the official ALEF ID Android SDK are documented here. The project uses [Semantic Versioning](https://semver.org/).

## 0.1.0 - 2026-11-29

### Added

- Initial Kotlin Android library for ALEF ID public OAuth 2.0 and OpenID Connect clients.
- Authorization Code flow with explicit S256 PKCE through AppAuth-Android `0.11.1`, using Custom Tabs or an installed system browser.
- HTTPS app-link and private custom-scheme callback policies, exact callback validation, single-use state, transaction expiry, cancellation, and callback substitution rejection.
- RS256 ID-token signature, issuer, audience, authorized-party, time, and nonce validation using Nimbus JOSE + JWT.
- UserInfo, explicit concurrent-safe refresh, refresh-token rotation, access/refresh-token revocation, local logout, and optional RP-initiated end-session.
- Keystore-backed AES-GCM storage for refresh credentials and pending authorization state. Access tokens and ID tokens remain in memory.
- Typed `AlefIdException` errors and stable `AlefIdErrorCode` values.
- Activity Result API examples, exact app-link and custom-scheme manifests, Digital Asset Links hosting example, and Android backup exclusions.
- JVM security/lifecycle tests and an instrumented Android Keystore round-trip test.
- Release AAR, sources JAR, and Maven publication configuration for `com.alef:id-android:0.1.0`.

### Verification boundary

Live integration was not run. Unit tests, Android builds, instrumented tests, and AAR packaging must be run in an environment with JDK 17 and Android SDK 35; absence of those tools is reported separately and is not a successful verification.
