package com.alef.id.android

import android.net.Uri

internal object CallbackUriValidator {
    private val singletonOAuthParameters = setOf("code", "state", "error", "error_description", "error_uri", "iss")

    fun validate(actual: Uri, expected: Uri) {
        if (actual.scheme != expected.scheme || actual.host != expected.host ||
            actual.port != expected.port || actual.encodedPath != expected.encodedPath ||
            actual.fragment != null
        ) {
            throw AlefIdException.InvalidCallback("The callback does not match the registered redirect URI")
        }

        val expectedNames = expected.queryParameterNames
        for (name in expectedNames) {
            if (actual.getQueryParameters(name) != expected.getQueryParameters(name)) {
                throw AlefIdException.InvalidCallback("The callback fixed query parameters do not match")
            }
        }
        for (name in singletonOAuthParameters) {
            if (actual.getQueryParameters(name).size > 1) {
                throw AlefIdException.InvalidCallback("The callback contains duplicate OAuth parameters")
            }
        }
        if (actual.getQueryParameter("code") != null && actual.getQueryParameter("error") != null) {
            throw AlefIdException.InvalidCallback("The callback contains both a code and an error")
        }
    }
}
