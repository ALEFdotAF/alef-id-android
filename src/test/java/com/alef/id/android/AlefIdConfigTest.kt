package com.alef.id.android

import android.net.Uri
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class AlefIdConfigTest {
    @Test
    fun `accepts HTTPS app links and private custom schemes`() {
        AlefIdConfig("https://identity.example.com", "client", "https://app.example.com/oauth/callback")
        AlefIdConfig("https://identity.example.com", "client", "alefid://app/oauth/callback")
    }

    @Test
    fun `rejects insecure or ambiguous redirects`() {
        for (redirect in listOf(
            "http://app.example.com/oauth/callback",
            "HTTPS://app.example.com/oauth/callback",
            "alefid:/oauth/callback",
            "alefid://app/oauth/callback#fragment",
        )) {
            assertThrows(AlefIdException.Configuration::class.java) {
                AlefIdConfig("https://identity.example.com", "client", redirect)
            }
        }
    }

    @Test
    fun `requires public OIDC configuration and S256-compatible inputs`() {
        val error = assertThrows(AlefIdException.Configuration::class.java) {
            AlefIdConfig("https://identity.example.com", "client", "alefid://app/callback", emptySet())
        }
        assertEquals(AlefIdErrorCode.CONFIGURATION_ERROR, error.code)
        assertThrows(AlefIdException.Configuration::class.java) {
            AlefIdConfig("http://identity.example.com", "client", "alefid://app/callback")
        }
    }

    private fun AlefIdConfig(issuer: String, clientId: String, redirect: String, scopes: Set<AlefScope> = linkedSetOf(AlefScope.OPENID)) =
        AlefIdConfig(Uri.parse(issuer), clientId, Uri.parse(redirect), scopes)
}
