package com.alef.id.android

import net.openid.appauth.AuthorizationServiceConfiguration
import net.openid.appauth.TokenResponse

internal class SessionMapper(
    private val idTokenValidator: IdTokenValidator,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    fun map(
        response: TokenResponse,
        config: AlefIdConfig,
        configuration: AuthorizationServiceConfiguration,
        expectedNonce: String,
        previous: Session? = null,
        fallbackScopes: Set<String> = config.scopes.mapTo(linkedSetOf(), AlefScope::wireValue),
        requireIdToken: Boolean = true,
    ): Session {
        val accessToken = response.accessToken?.takeIf(String::isNotBlank)
            ?: throw AlefIdException.InvalidTokenResponse("The token response is missing an access token")
        val expiresAt = response.accessTokenExpirationTime
            ?: throw AlefIdException.InvalidTokenResponse("The token response is missing an access-token expiry")
        if (expiresAt <= clock() || !response.tokenType.equals("Bearer", ignoreCase = true)) {
            throw AlefIdException.InvalidTokenResponse()
        }
        val encodedIdToken = response.idToken ?: previous?.tokens?.idToken
        if (encodedIdToken == null && requireIdToken) {
            throw AlefIdException.InvalidTokenResponse("The token response is missing an ID token")
        }
        val claims = if (response.idToken != null) {
            val jwksUri = configuration.discoveryDoc?.jwksUri ?: throw AlefIdException.Discovery()
            idTokenValidator.validate(encodedIdToken, config, jwksUri, expectedNonce)
        } else {
            previous?.tokens?.idTokenClaims
        }
        val grantedScopes = response.scopeSet ?: previous?.tokens?.scopes ?: fallbackScopes
        val allowedScopes = previous?.tokens?.scopes ?: fallbackScopes
        if (!allowedScopes.containsAll(grantedScopes)) {
            throw AlefIdException.InvalidTokenResponse("The token response expanded the granted scopes")
        }
        return Session(
            tokens = AlefTokens(
                accessToken = accessToken,
                idToken = encodedIdToken,
                expiresAtEpochMillis = expiresAt,
                scopes = grantedScopes.toSet(),
                idTokenClaims = claims,
            ),
            refreshToken = response.refreshToken ?: previous?.refreshToken,
        )
    }
}
