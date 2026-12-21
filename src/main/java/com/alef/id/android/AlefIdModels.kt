package com.alef.id.android

import android.net.Uri

enum class AlefScope(internal val wireValue: String) {
    OPENID("openid"),
    PROFILE("profile"),
    EMAIL("email"),
    PHONE("phone"),
    PICTURE("picture"),
    OFFLINE_ACCESS("offline_access"),
}

enum class AlefPrompt(internal val wireValue: String) {
    NONE("none"),
    LOGIN("login"),
    CONSENT("consent"),
    SELECT_ACCOUNT("select_account"),
}

data class AlefIdConfig @JvmOverloads constructor(
    val issuer: Uri,
    val clientId: String,
    val redirectUri: Uri,
    val scopes: Set<AlefScope> = linkedSetOf(AlefScope.OPENID, AlefScope.PROFILE, AlefScope.EMAIL),
    val persistRefreshToken: Boolean = true,
    val requestTimeoutMillis: Int = 10_000,
    val authorizationTtlMillis: Long = 600_000,
) {
    init {
        requireConfig(clientId.isNotBlank()) { "clientId is required" }
        requireConfig(AlefScope.OPENID in scopes) { "scopes must contain OPENID" }
        requireConfig(requestTimeoutMillis > 0) { "requestTimeoutMillis must be positive" }
        requireConfig(authorizationTtlMillis > 0) { "authorizationTtlMillis must be positive" }
        requireHttps(issuer, "issuer", allowLoopback = true)
        requireValidRedirect(redirectUri, "redirectUri")
    }
}

data class AlefLoginOptions @JvmOverloads constructor(
    val prompt: AlefPrompt? = null,
    val loginHint: String? = null,
    val returnTo: String? = null,
    val additionalParameters: Map<String, String> = emptyMap(),
)

data class AlefIdTokenClaims(
    val issuer: String,
    val subject: String,
    val audience: List<String>,
    val expiresAtEpochSeconds: Long,
    val issuedAtEpochSeconds: Long,
    val nonce: String,
    val claims: Map<String, Any?>,
)

data class AlefTokens(
    val accessToken: String,
    val idToken: String?,
    val tokenType: String = "Bearer",
    val expiresAtEpochMillis: Long,
    val scopes: Set<String>,
    val idTokenClaims: AlefIdTokenClaims?,
)

data class AlefProfile(
    val subject: String,
    val claims: Map<String, Any?>,
) {
    val name: String? get() = claims["name"] as? String
    val email: String? get() = claims["email"] as? String
    val picture: String? get() = claims["picture"] as? String
}

data class AlefCallbackResult(
    val tokens: AlefTokens,
    val returnTo: String? = null,
)

enum class AlefTokenType(internal val wireValue: String) {
    ACCESS_TOKEN("access_token"),
    REFRESH_TOKEN("refresh_token"),
}

internal data class Session(
    val tokens: AlefTokens,
    val refreshToken: String?,
)

internal fun requireConfig(value: Boolean, lazyMessage: () -> String) {
    if (!value) throw AlefIdException.Configuration(lazyMessage())
}

internal fun requireHttps(uri: Uri, field: String, allowLoopback: Boolean = false) {
    requireConfig(uri.isAbsolute && !uri.isRelative) { "$field must be absolute" }
    requireConfig(uri.fragment == null) { "$field must not contain a fragment" }
    requireConfig(uri.userInfo == null) { "$field must not contain user information" }
    val loopback = allowLoopback && uri.host in setOf("127.0.0.1", "localhost", "::1")
    requireConfig(uri.scheme == "https" || (loopback && uri.scheme == "http")) {
        "$field must use HTTPS${if (allowLoopback) " except on loopback" else ""}"
    }
    requireConfig(!uri.host.isNullOrBlank()) { "$field must contain a host" }
}

internal fun requireValidRedirect(uri: Uri, field: String) {
    requireConfig(uri.isAbsolute && !uri.isRelative) { "$field must be absolute" }
    requireConfig(!uri.scheme.isNullOrBlank()) { "$field must contain a scheme" }
    requireConfig(uri.fragment == null) { "$field must not contain a fragment" }
    requireConfig(uri.userInfo == null) { "$field must not contain user information" }
    if (uri.scheme == "https") {
        requireConfig(!uri.host.isNullOrBlank()) { "$field app link must contain a host" }
    } else {
        requireConfig(uri.scheme != "http") { "$field must be an HTTPS app link or private custom scheme" }
        requireConfig(uri.scheme == uri.scheme?.lowercase()) { "$field custom scheme must be lowercase" }
        requireConfig(Regex("^[a-z][a-z0-9+.-]*$").matches(uri.scheme.orEmpty())) {
            "$field contains an invalid custom scheme"
        }
        requireConfig(!uri.host.isNullOrBlank()) { "$field custom URI must contain a host" }
    }
}
