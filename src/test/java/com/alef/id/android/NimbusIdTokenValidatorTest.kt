package com.alef.id.android

import android.net.Uri
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class NimbusIdTokenValidatorTest {
    private val config = AlefIdConfig(
        Uri.parse("https://identity.example.com"),
        "android-client",
        Uri.parse("alefid://app/callback"),
    )
    private val validator = NimbusIdTokenValidator(
        jwkSetLoader = { JWKSet(TestTokens.signingKey.toPublicJWK()) },
    )

    @Test
    fun `validates a real RS256 signature and claims`() {
        val token = TestTokens.idToken(config.issuer.toString(), config.clientId, nonce = "nonce")
        val claims = validator.validate(token, config, Uri.parse("https://identity.example.com/jwks"), "nonce")
        assertEquals("user-123", claims.subject)
        assertEquals("nonce", claims.nonce)
    }

    @Test
    fun `rejects a token signed by a different key`() {
        val otherKey = RSAKeyGenerator(2048).keyID(TestTokens.signingKey.keyID).generate()
        val token = TestTokens.idToken(config.issuer.toString(), config.clientId, nonce = "nonce", key = otherKey)
        assertThrows(AlefIdException.InvalidIdToken::class.java) {
            validator.validate(token, config, Uri.parse("https://identity.example.com/jwks"), "nonce")
        }
    }

    @Test
    fun `rejects nonce substitution`() {
        val token = TestTokens.idToken(config.issuer.toString(), config.clientId, nonce = "attacker-nonce")
        assertThrows(AlefIdException.InvalidIdToken::class.java) {
            validator.validate(token, config, Uri.parse("https://identity.example.com/jwks"), "expected-nonce")
        }
    }

    @Test
    fun `rejects missing empty whitespace and non-string subjects`() {
        val jwks = Uri.parse("https://identity.example.com/jwks")
        val missing = TestTokens.idToken(
            config.issuer.toString(),
            config.clientId,
            nonce = "nonce",
            includeSubject = false,
        )
        val empty = TestTokens.idToken(config.issuer.toString(), config.clientId, nonce = "nonce", subjectClaim = "")
        val whitespace = TestTokens.idToken(config.issuer.toString(), config.clientId, nonce = "nonce", subjectClaim = "   ")
        val numeric = TestTokens.idToken(config.issuer.toString(), config.clientId, nonce = "nonce", subjectClaim = 12345)
        for ((label, token) in listOf(
            "missing" to missing,
            "empty" to empty,
            "whitespace" to whitespace,
            "numeric" to numeric,
        )) {
            try {
                validator.validate(token, config, jwks, "nonce")
                throw AssertionError("Expected rejection for $label subject")
            } catch (error: AlefIdException.InvalidIdToken) {
                // expected
            }
        }
    }

    @Test
    fun `rejects an expired token`() {
        val now = System.currentTimeMillis() / 1_000
        val token = TestTokens.idToken(
            config.issuer.toString(),
            config.clientId,
            nonce = "nonce",
            nowSeconds = now - 1_000,
        )
        assertThrows(AlefIdException.InvalidIdToken::class.java) {
            validator.validate(token, config, Uri.parse("https://identity.example.com/jwks"), "nonce")
        }
    }
}
