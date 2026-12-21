package com.alef.id.android

import android.net.Uri
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier
import com.nimbusds.jwt.proc.DefaultJWTProcessor
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import java.net.URI
import java.util.Date
import java.util.concurrent.TimeUnit

internal fun interface IdTokenValidator {
    fun validate(
        idToken: String,
        config: AlefIdConfig,
        jwksUri: Uri,
        expectedNonce: String,
    ): AlefIdTokenClaims
}

internal class NimbusIdTokenValidator(
    private val jwkSetLoader: (Uri) -> JWKSet = ::loadJwkSet,
    private val clock: () -> Long = System::currentTimeMillis,
) : IdTokenValidator {
    override fun validate(
        idToken: String,
        config: AlefIdConfig,
        jwksUri: Uri,
        expectedNonce: String,
    ): AlefIdTokenClaims {
        try {
            val keySource = ImmutableJWKSet<SecurityContext>(jwkSetLoader(jwksUri))
            val processor = DefaultJWTProcessor<SecurityContext>()
            processor.jwsKeySelector = JWSVerificationKeySelector(JWSAlgorithm.RS256, keySource)
            val expectedClaims = JWTClaimsSet.Builder()
                .issuer(config.issuer.toString())
                .audience(config.clientId)
                .build()
            val claimsVerifier = DefaultJWTClaimsVerifier<SecurityContext>(
                expectedClaims,
                setOf("sub", "exp", "iat", "nonce"),
            )
            claimsVerifier.maxClockSkew = CLOCK_SKEW_SECONDS
            processor.jwtClaimsSetVerifier = claimsVerifier
            val claims = processor.process(idToken, null)
            validateClaims(claims, config, expectedNonce)
            return claims.toAlefClaims()
        } catch (error: AlefIdException) {
            throw error
        } catch (error: Exception) {
            throw AlefIdException.InvalidIdToken(error)
        }
    }

    private fun validateClaims(claims: JWTClaimsSet, config: AlefIdConfig, expectedNonce: String) {
        val subject = claims.subject
        val nonce = claims.getStringClaim("nonce")
        val issuedAt = claims.issueTime ?: throw AlefIdException.InvalidIdToken()
        if (subject.isNullOrEmpty() || nonce != expectedNonce) throw AlefIdException.InvalidIdToken()
        val authorizedParty = claims.getStringClaim("azp")
        if ((claims.audience.size > 1 || authorizedParty != null) && authorizedParty != config.clientId) {
            throw AlefIdException.InvalidIdToken()
        }
        val maxIat = Date(clock() - TimeUnit.SECONDS.toMillis(MAX_ID_TOKEN_AGE_SECONDS))
        val futureIat = Date(clock() + TimeUnit.SECONDS.toMillis(CLOCK_SKEW_SECONDS))
        if (issuedAt.before(maxIat) || issuedAt.after(futureIat)) throw AlefIdException.InvalidIdToken()
    }

    private companion object {
        const val CLOCK_SKEW_SECONDS = 30
        const val MAX_ID_TOKEN_AGE_SECONDS = 900L
    }
}

private fun loadJwkSet(uri: Uri): JWKSet = JWKSet.load(URI(uri.toString()).toURL(), 10_000, 10_000, 262_144)

private fun JWTClaimsSet.toAlefClaims(): AlefIdTokenClaims = AlefIdTokenClaims(
    issuer = issuer,
    subject = subject,
    audience = audience.toList(),
    expiresAtEpochSeconds = expirationTime.time / 1_000,
    issuedAtEpochSeconds = issueTime.time / 1_000,
    nonce = getStringClaim("nonce"),
    claims = claims.toMap(),
)
