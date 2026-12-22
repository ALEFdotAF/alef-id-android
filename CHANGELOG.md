# Changelog

All notable changes to the official ALEF ID Android SDK are documented here. The project uses [Semantic Versioning](https://semver.org/).

## Unreleased

### Fixed

- Restored compilation of the Android library and committed the Gradle 8.11.1 wrapper JAR.
- Allowed AppAuth discovery and token requests over HTTP on loopback issuers, matching the documented local-development policy, without following redirects.
- Loaded JWKS without following HTTP redirects, kept the 256 KiB limit, and required `jwks_uri` to use the issuer scheme and host except on loopback.
- Discarded in-flight refresh results after logout, revocation, or a newer sign-in so a stale refresh cannot restore or overwrite a session.
- Bound UserInfo and refreshed ID tokens to the stored issuer and `sub` after process recreation, including restore refreshes that omit the ID token.
- Rejected authorization-code responses that omit a refresh token when `offline_access` was requested, without replacing the previously stored credential.
- Kept the previous refresh token in memory when a refresh response omitted `refresh_token`.
- Validated the RFC 9207 callback `iss` parameter, including duplicate values and discovery advertisement.
- Rejected blank ID-token `sub` values.
- Upgraded `nimbus-jose-jwt` to 9.37.4 for CVE-2025-53864.
- Kept an unexpired pending authorization transaction when a second start is attempted.

### Changed

- UserInfo subject matching now applies after restore even when ID-token claims are absent, using the subject stored with the refresh credential. Older stored credentials without a subject remain readable; UserInfo then fails closed until a validated subject is available.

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
