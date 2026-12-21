package com.alef.id.android

enum class AlefIdErrorCode {
    CONFIGURATION_ERROR,
    DISCOVERY_FAILED,
    BROWSER_UNAVAILABLE,
    AUTHORIZATION_CANCELLED,
    AUTHORIZATION_DENIED,
    AUTHORIZATION_FAILED,
    INVALID_CALLBACK,
    INVALID_STATE,
    TOKEN_EXCHANGE_FAILED,
    INVALID_TOKEN_RESPONSE,
    INVALID_ID_TOKEN,
    MISSING_TOKEN,
    USERINFO_FAILED,
    REFRESH_FAILED,
    REVOCATION_FAILED,
    LOGOUT_FAILED,
    SECURE_STORAGE_FAILED,
    CLIENT_CLOSED,
}

sealed class AlefIdException(
    val code: AlefIdErrorCode,
    message: String,
    val providerError: String? = null,
    cause: Throwable? = null,
) : Exception(message, cause) {
    class Configuration(message: String, cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.CONFIGURATION_ERROR, message, cause = cause)

    class Discovery(cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.DISCOVERY_FAILED, "ALEF ID discovery failed", cause = cause)

    class BrowserUnavailable(cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.BROWSER_UNAVAILABLE, "No compatible system browser is available", cause = cause)

    class AuthorizationCancelled :
        AlefIdException(AlefIdErrorCode.AUTHORIZATION_CANCELLED, "Authorization was cancelled")

    class AuthorizationDenied(providerError: String?) :
        AlefIdException(AlefIdErrorCode.AUTHORIZATION_DENIED, "ALEF ID authorization was denied", providerError)

    class AuthorizationFailed(providerError: String? = null, cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.AUTHORIZATION_FAILED, "ALEF ID authorization failed", providerError, cause)

    class InvalidCallback(message: String = "The authorization callback is invalid") :
        AlefIdException(AlefIdErrorCode.INVALID_CALLBACK, message)

    class InvalidState :
        AlefIdException(AlefIdErrorCode.INVALID_STATE, "The authorization transaction is unknown, expired, substituted, or already consumed")

    class TokenExchange(providerError: String? = null, cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.TOKEN_EXCHANGE_FAILED, "Authorization code exchange failed", providerError, cause)

    class InvalidTokenResponse(message: String = "The token response is invalid", cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.INVALID_TOKEN_RESPONSE, message, cause = cause)

    class InvalidIdToken(cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.INVALID_ID_TOKEN, "ID token validation failed", cause = cause)

    class MissingToken(message: String) :
        AlefIdException(AlefIdErrorCode.MISSING_TOKEN, message)

    class UserInfo(val httpStatus: Int? = null, cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.USERINFO_FAILED, "UserInfo request failed", cause = cause)

    class Refresh(providerError: String? = null, cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.REFRESH_FAILED, "Token refresh failed", providerError, cause)

    class Revocation(providerError: String? = null, val httpStatus: Int? = null, cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.REVOCATION_FAILED, "Token revocation failed", providerError, cause)

    class Logout(cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.LOGOUT_FAILED, "Local logout completed, but remote token revocation failed", cause = cause)

    class SecureStorage(cause: Throwable? = null) :
        AlefIdException(AlefIdErrorCode.SECURE_STORAGE_FAILED, "Secure credential storage failed", cause = cause)

    class ClientClosed :
        AlefIdException(AlefIdErrorCode.CLIENT_CLOSED, "The ALEF ID client is closed")
}
