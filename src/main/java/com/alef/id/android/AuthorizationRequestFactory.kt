package com.alef.id.android

import android.util.Base64
import java.security.SecureRandom
import net.openid.appauth.AuthorizationRequest
import net.openid.appauth.AuthorizationServiceConfiguration
import net.openid.appauth.CodeVerifierUtil
import net.openid.appauth.ResponseTypeValues

internal class AuthorizationRequestFactory(
    private val secureRandom: SecureRandom = SecureRandom(),
) {
    fun create(
        configuration: AuthorizationServiceConfiguration,
        config: AlefIdConfig,
        options: AlefLoginOptions,
    ): AuthorizationRequest {
        val verifier = CodeVerifierUtil.generateRandomCodeVerifier(secureRandom, 64)
        return AuthorizationRequest.Builder(
            configuration,
            config.clientId,
            ResponseTypeValues.CODE,
            config.redirectUri,
        )
            .setState(randomValue())
            .setNonce(randomValue())
            .setCodeVerifier(
                verifier,
                CodeVerifierUtil.deriveCodeVerifierChallenge(verifier),
                AuthorizationRequest.CODE_CHALLENGE_METHOD_S256,
            )
            .setScopes(config.scopes.map(AlefScope::wireValue))
            .setPrompt(options.prompt?.wireValue)
            .setLoginHint(options.loginHint)
            .setAdditionalParameters(options.additionalParameters)
            .build()
    }

    private fun randomValue(): String {
        val bytes = ByteArray(32)
        secureRandom.nextBytes(bytes)
        return Base64.encodeToString(bytes, Base64.NO_WRAP or Base64.NO_PADDING or Base64.URL_SAFE)
    }
}
