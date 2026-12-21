package com.alef.id.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class RefreshCredentialStoreTest {
    @Test
    fun `round trips rotated refresh metadata`() {
        val values = FakeSecureValueStore()
        val store = RefreshCredentialStore(values)
        store.write(StoredRefreshCredential("refresh", "nonce", setOf("openid", "offline_access")))
        assertEquals("refresh", store.read()?.token)
        assertEquals("nonce", store.read()?.nonce)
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
}
