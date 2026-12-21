package com.alef.id.android

import android.net.Uri
import net.openid.appauth.AuthorizationServiceConfiguration
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class AuthorizationRequestFactoryTest {
    @Test
    fun `creates code flow with explicit S256 state nonce and no secret`() {
        val configuration = AuthorizationServiceConfiguration(
            Uri.parse("https://identity.example.com/authorize"),
            Uri.parse("https://identity.example.com/token"),
        )
        val config = AlefIdConfig(
            Uri.parse("https://identity.example.com"),
            "public-client",
            Uri.parse("https://app.example.com/oauth/callback"),
        )
        val request = AuthorizationRequestFactory().create(
            configuration,
            config,
            AlefLoginOptions(prompt = AlefPrompt.LOGIN, loginHint = "person@example.com", returnTo = "dashboard"),
        )
        val uri = request.toUri()
        assertEquals("code", request.responseType)
        assertEquals("S256", request.codeVerifierChallengeMethod)
        assertNotEquals(request.codeVerifier, request.codeVerifierChallenge)
        assertNotNull(request.state)
        assertNotNull(request.nonce)
        assertEquals("login", uri.getQueryParameter("prompt"))
        assertFalse(uri.toString().contains("client_secret"))
        assertFalse(uri.toString().contains("code_verifier="))
    }
}
