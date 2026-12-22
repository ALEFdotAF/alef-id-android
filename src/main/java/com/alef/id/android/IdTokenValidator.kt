package com.alef.id.android

import android.net.Uri
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier
import com.nimbusds.jwt.proc.DefaultJWTProcessor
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
    private val jwkSetLoader: (Uri) -> JWKSet = { uri -> loadJwkSet(uri) },
    private val clock: () -> Long = System::currentTimeMillis,
) : IdTokenValidator {
    constructor(http: HttpClient, clock: () -> Long = System::currentTimeMillis) : this(
        jwkSetLoader = { uri -> loadJwkSet(http, uri) },
        clock = clock,
    )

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
            validateClaims(idToken, claims, config, expectedNonce)
            return claims.toAlefClaims()
        } catch (error: AlefIdException) {
            throw error
        } catch (error: Exception) {
            throw AlefIdException.InvalidIdToken(error)
        }
    }

    private fun validateClaims(
        idToken: String,
        claims: JWTClaimsSet,
        config: AlefIdConfig,
        expectedNonce: String,
    ) {
        val payloadSubject = SignedJWT.parse(idToken).payload.toJSONObject()?.get("sub")
        val subject = payloadSubject as? String
        val nonce = claims.getStringClaim("nonce")
        val issuedAt = claims.issueTime ?: throw AlefIdException.InvalidIdToken()
        if (subject.isNullOrBlank() || nonce != expectedNonce) throw AlefIdException.InvalidIdToken()
        val authorizedParty = claims.getStringClaim("azp")
        if ((claims.audience.size > 1 || authorizedParty != null) && authorizedParty != config.clientId) {
            throw AlefIdException.InvalidIdToken()
        }
        val maxIat = Date(clock() - TimeUnit.SECONDS.toMillis(MAX_ID_TOKEN_AGE_SECONDS))
        val futureIat = Date(clock() + TimeUnit.SECONDS.toMillis(CLOCK_SKEW_SECONDS.toLong()))
        if (issuedAt.before(maxIat) || issuedAt.after(futureIat)) throw AlefIdException.InvalidIdToken()
    }

    private companion object {
        const val CLOCK_SKEW_SECONDS = 30
        const val MAX_ID_TOKEN_AGE_SECONDS = 900L
    }
}

internal fun loadJwkSet(http: HttpClient, uri: Uri): JWKSet {
    val result = try {
        http.getBlocking(uri, HttpClient.MAX_JWKS_BYTES)
    } catch (error: RedirectRejectedException) {
        throw AlefIdException.InvalidIdToken(error)
    } catch (error: AlefIdException) {
        throw AlefIdException.InvalidIdToken(error)
    }
    if (result.status !in 200..299) throw AlefIdException.InvalidIdToken()
    return try {
        JWKSet.parse(result.body)
    } catch (error: Exception) {
        throw AlefIdException.InvalidIdToken(error)
    }
}

private fun loadJwkSet(uri: Uri): JWKSet = loadJwkSet(HttpClient(10_000), uri)

private fun JWTClaimsSet.toAlefClaims(): AlefIdTokenClaims = AlefIdTokenClaims(
    issuer = issuer,
    subject = subject,
    audience = audience.toList(),
    expiresAtEpochSeconds = expirationTime.time / 1_000,
    issuedAtEpochSeconds = issueTime.time / 1_000,
    nonce = getStringClaim("nonce"),
    claims = claims.toMap(),
)
