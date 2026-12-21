package com.alef.id.android

import net.openid.appauth.AuthorizationException

internal fun AuthorizationException.safeProviderError(): String? =
    error?.takeIf { Regex("^[A-Za-z0-9_-]{1,128}$").matches(it) }

internal fun AuthorizationException.toAlefAuthorizationError(): AlefIdException {
    if (type == AuthorizationException.TYPE_GENERAL_ERROR &&
        (code == AuthorizationException.GeneralErrors.USER_CANCELED_AUTH_FLOW.code ||
            code == AuthorizationException.GeneralErrors.PROGRAM_CANCELED_AUTH_FLOW.code)
    ) {
        return AlefIdException.AuthorizationCancelled()
    }
    return when (error) {
        "access_denied" -> AlefIdException.AuthorizationDenied(safeProviderError())
        else -> AlefIdException.AuthorizationFailed(safeProviderError(), this)
    }
}
