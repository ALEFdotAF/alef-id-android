# ALEF ID Android SDK — `com.alef:id-android` (0.1.0)

**Package:** `com.alef:id-android` · **Version:** `0.1.0` · **Runtime:** Android API 24+; JDK 17+ build · **License:** MIT

> **Status:** Local source and unit-test deliverable. Live ALEF ID interoperability, OIDC certification, and public package-registry publication are not claimed; see the verification and live-integration sections below.

## Package details

| Field | Value |
| --- | --- |
| Package | `com.alef:id-android` |
| Version | `0.1.0` |
| Runtime | Android API 24+; JDK 17+ build |
| Product | ALEF ID OAuth 2.0 / OpenID Connect |
| Repository | `https://github.com/ALEFdotAF/alef-id-android` |
| Brand and login elements | [`BRAND.md`](BRAND.md) |
| License | MIT |

## Contents

- [Requirements](#requirements)
- [Install](#install)
  - [Callback manifest setup](#callback-manifest-setup)
  - [Backup configuration](#backup-configuration)
- [Configure and sign in](#configure-and-sign-in)
- [Session, UserInfo, and refresh](#session-userinfo-and-refresh)
- [Revocation and logout](#revocation-and-logout)
- [Typed errors](#typed-errors)
- [Upgrade](#upgrade)
- [Build, test, and package](#build-test-and-package)
- [Live integration status](#live-integration-status)

## Requirements

- Android API 23 or later.
- JDK 17, Android SDK 35, and a compatible current Android build environment when compiling the SDK.
- A public ALEF ID OAuth client. Register its exact callback and, if used, exact post-logout callback.
- An installed browser. AppAuth selects a Custom Tabs-capable browser when available and otherwise uses a system browser.
- HTTPS discovery and endpoints. Plain HTTP is accepted only for a loopback issuer during local development.

## Install

The Maven coordinates are `com.alef:id-android:0.1.0`. For a repository publication, add that Maven repository and:

```kotlin
dependencies {
    implementation("com.alef:id-android:0.1.0")
}
```

To install this package's locally built release into `mavenLocal()`:

```sh
./gradlew publishReleasePublicationToMavenLocal
```

On Windows, use `gradlew.bat`. Add `mavenLocal()` to the consuming application's repositories and the same dependency declaration. Do not copy source into the existing Capacitor application; this package is independent of it.

### Callback manifest setup

Use either an HTTPS app link or a private custom scheme. Both are exact, registered URIs. AppAuth's `RedirectUriReceiverActivity` receives the callback and returns it through its management Activity; the SDK then validates the callback URI, state, transaction age, original request, code, PKCE verifier, and signed ID token.

#### HTTPS app link (preferred)

The complete example is in [`examples/callback-app/AndroidManifest.xml`](examples/callback-app/AndroidManifest.xml). Replace the host, path, package, and signing fingerprint with production values:

```xml
<activity
    android:name="net.openid.appauth.RedirectUriReceiverActivity"
    android:exported="true"
    tools:node="replace">
    <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data
            android:scheme="https"
            android:host="alef.af"
            android:path="/oauth/callback" />
    </intent-filter>
</activity>
```

Declare the `tools` namespace on `<manifest>`. `tools:node="replace"` removes AppAuth's generic custom-scheme filter instead of enabling both policies accidentally. Use `android:path`, not `pathPrefix`, for the exact callback. App links require API 23+ verification and a working Digital Asset Links association; `autoVerify` alone is not proof of ownership.

Host [`examples/hosting/.well-known/assetlinks.json`](examples/hosting/.well-known/assetlinks.json) at:

```text
https://alef.af/.well-known/assetlinks.json
```

Serve it over HTTPS as `application/json`, without a redirect or authentication. Replace the placeholder with each release signing certificate's uppercase, colon-separated SHA-256 fingerprint and set the real application package. A fingerprint placeholder must never be deployed. Test installation and link verification on the target Android versions before release.

#### Private custom scheme

Use a reverse-domain-style, lowercase scheme unique to the application. Configure AppAuth's placeholder in the consuming app:

```kotlin
android {
    defaultConfig {
        manifestPlaceholders["appAuthRedirectScheme"] = "com.alef.example"
    }
}
```

Use the exact redirect `com.alef.example://oauth/callback`. Android custom schemes do not provide domain ownership; app links are preferred where possible. Do not use `http`, wildcard hosts, implicit callbacks, or a shared/generic scheme. The SDK still checks the exact scheme, host, port, path, fixed query values, and single-use state.

### Backup configuration

Keystore keys are not portable to another device or a restored installation. Exclude `com.alef.id.android.secure.xml` from cloud backup and device transfer as shown in [`examples/callback-app/res/xml`](examples/callback-app/res/xml). The file contains only AES-GCM ciphertext for refresh credentials and pending protocol state, but restoring it without its key is not a supported session migration mechanism.

## Configure and sign in

```kotlin
val alefId = AlefIdClient(
    context,
    AlefIdConfig(
        issuer = Uri.parse("https://id.api.alef.af"),
        clientId = "your-public-android-client",
        redirectUri = Uri.parse("https://alef.af/oauth/callback"),
        scopes = linkedSetOf(
            AlefScope.OPENID,
            AlefScope.PROFILE,
            AlefScope.EMAIL,
            AlefScope.OFFLINE_ACCESS,
        ),
    ),
)
```

`OPENID` is mandatory. `OFFLINE_ACCESS` is required when requesting a new ALEF refresh token. There is no `clientSecret` configuration property and the token endpoint uses public-client authentication (`none`).

Use Android's Activity Result API. The full setup is in [`examples/callback-app/LoginActivity.kt`](examples/callback-app/LoginActivity.kt):

```kotlin
private val authorization = registerForActivityResult(
    ActivityResultContracts.StartActivityForResult(),
) { result ->
    lifecycleScope.launch {
        try {
            val callback = alefId.handleAuthorizationResult(result.resultCode, result.data)
            if (callback.returnTo == "dashboard") openDashboard()
        } catch (error: AlefIdException.AuthorizationCancelled) {
            showSignedOut()
        } catch (error: AlefIdException) {
            showSafeError(error.code)
        }
    }
}

lifecycleScope.launch {
    authorization.launch(
        alefId.createAuthorizationIntent(AlefLoginOptions(returnTo = "dashboard")),
    )
}
```

Only one authorization transaction may be active per client. A new start while one is pending fails rather than replacing state. `cancelAuthorization()` invalidates the pending callback; it cannot close a browser tab already shown by the operating system. Back/tab cancellation returns `AUTHORIZATION_CANCELLED`. Callbacks are consumed before token exchange, so replay, substitution, expiry, and late callbacks fail closed. `returnTo` is application data, not a trusted authorization decision; allowlist destinations before navigation.

Call `close()` when the owning lifecycle permanently ends. Do not log intents, callback URLs, authorization codes, tokens, secure storage, or exception causes from untrusted provider responses.

## Session, UserInfo, and refresh

```kotlin
val tokens = alefId.currentTokens()       // In-memory session, or null after process recreation.
val profile = alefId.getUserInfo()        // Bearer request; validates a non-empty subject.
val refreshed = alefId.refresh()          // Explicit only; no silent timer.
```

The initial token response must include a valid signed RS256 ID token. Issuer, audience, authorized party, expiration, issue time, maximum token age, and nonce are checked. UserInfo's subject must match the validated ID-token subject, or the subject stored with the refresh credential when a restore refresh omitted the ID token. An unbound UserInfo subject is rejected.

Access tokens and ID tokens are memory-only. With `persistRefreshToken = true` (the default), the refresh token, expected nonce, granted scopes, validated subject, and issuer are stored as AES-GCM ciphertext using a non-exportable Android Keystore key. A rotated refresh token replaces the previous encrypted credential. Access and ID tokens are never written to SharedPreferences, files, or backups by this SDK.

After process recreation, call `refresh()` explicitly to restore a session. If ALEF omits a new ID token during that restore, `AlefTokens.idToken` and `idTokenClaims` are null while the prior expected nonce remains protected for validating a future refreshed ID token. Set `persistRefreshToken = false` to disable restoration. Keystore invalidation, corruption, or restore without the original key clears the unusable record and requires sign-in.

## Revocation and logout

```kotlin
alefId.revoke(AlefTokenType.ACCESS_TOKEN)
alefId.revoke(AlefTokenType.REFRESH_TOKEN)

alefId.logout()                 // Revoke refresh when present, otherwise access; always clear locally.
alefId.logout(revoke = false)   // Local-only logout.
```

Successful explicit revocation clears local SDK session state. Logout clears local state even when remote revocation fails and reports `LOGOUT_FAILED`; catch that error and show a safe message. Revocation uses RFC 7009 form parameters and the public client ID, never a secret.

Local logout/revocation does **not** clear the central ALEF browser SSO cookie. For RP-initiated end-session when discovery advertises `end_session_endpoint`:

```kotlin
val endSession = alefId.createEndSessionIntent(
    Uri.parse("https://alef.af/oauth/logout/callback"),
)
alefId.logout()
if (endSession != null) endSessionLauncher.launch(endSession)

// In that launcher's ActivityResult callback:
alefId.handleEndSessionResult(result.resultCode, result.data)
```

Register the exact post-logout callback with ALEF ID and add its own app-link/custom-scheme route if used. End-session state is single-use. Creating the intent before local logout preserves the required ID-token hint in the browser request. The end-session hint is intentionally sent to the configured provider's browser endpoint, never logged by the SDK.

## Typed errors

Expected SDK failures derive from `AlefIdException` and expose a stable `code`, an optional sanitized `providerError`, and selected HTTP status for UserInfo/revocation. Codes cover configuration, discovery, missing browser, cancellation, denial, invalid callback/state, token exchange, invalid token/ID token, missing token, UserInfo, refresh, revocation, logout, secure storage, and closed-client use. Server response descriptions and token values are not included in SDK messages.

## Upgrade

`0.1.0` is the initial Android release; no earlier migration is required. Upgrade the Maven coordinate to `0.1.x` and review `CHANGELOG.md`. Before 1.0, minor versions may contain breaking changes. Pin exact versions for reproducible deployments. Re-run strict builds, unit tests, app-link verification, callback replay/cancellation tests, refresh rotation, revocation, logout, and backup/restore review whenever upgrading or changing issuer, client ID, redirect, signing certificate, or storage behavior.

## Build, test, and package

From this package directory:

```sh
./gradlew testReleaseUnitTest
./gradlew assembleRelease
./gradlew packageRelease
./gradlew publishReleasePublicationToMavenLocal
```

Expected local artifacts after a successful build:

- `build/outputs/aar/alef-id-android-release.aar`
- A release sources JAR under `build/libs/` when the publication sources tasks are run.
- Maven Local publication `com.alef:id-android:0.1.0`

For the real Keystore test on an API 23+ emulator or device:

```sh
./gradlew connectedDebugAndroidTest
```

JVM tests use AppAuth, MockWebServer, Robolectric, and real Nimbus RSA signatures. They do not prove device Keystore behavior, browser routing, app-link verification, or live identity interoperability.

## Live integration status

**Live integration: NOT RUN.** No live login, callback, refresh, revocation, end-session, OIDC certification, emulator, or physical-device success is claimed by this source package.
