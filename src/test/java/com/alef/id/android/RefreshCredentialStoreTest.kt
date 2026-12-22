package com.alef.id.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class RefreshCredentialStoreTest {
    @Test
    fun `round trips rotated refresh metadata`() {
        val values = FakeSecureValueStore()
        val store = RefreshCredentialStore(values)
        store.write(
            StoredRefreshCredential(
                "refresh",
                "nonce",
                setOf("openid", "offline_access"),
                subject = "user-123",
                issuer = "https://identity.example.com",
            ),
        )
        assertEquals("refresh", store.read()?.token)
        assertEquals("nonce", store.read()?.nonce)
        assertEquals("user-123", store.read()?.subject)
        assertEquals("https://identity.example.com", store.read()?.issuer)
        store.clear()
        assertNull(store.read())
    }

    @Test
    fun `malformed secure data fails closed`() {
        val values = FakeSecureValueStore()
        values.write("refresh-credential.v1", "not-json")
        assertNull(RefreshCredentialStore(values).read())
        assertNull(values.snapshot()["refresh-credential.v1"])
    }

    @Test
    fun `reads older records that omit subject and issuer`() {
        val values = FakeSecureValueStore()
        values.write(
            "refresh-credential.v1",
            """{"token":"refresh","nonce":"nonce","scopes":["openid"]}""",
        )
        val credential = RefreshCredentialStore(values).read()
        assertEquals("refresh", credential?.token)
        assertEquals("nonce", credential?.nonce)
        assertNull(credential?.subject)
        assertNull(credential?.issuer)
    }
}
