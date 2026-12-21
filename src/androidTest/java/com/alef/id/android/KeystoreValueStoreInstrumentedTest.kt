package com.alef.id.android

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class KeystoreValueStoreInstrumentedTest {
    @Test
    fun refreshCredentialRoundTripUsesCiphertextAndClears() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val preferenceName = "alef-id-test-${System.nanoTime()}"
        val store = KeystoreValueStore(context, preferenceName, "alef-id-test-key-${System.nanoTime()}")
        store.write("refresh", "refresh-token-value")

        val preferences = context.getSharedPreferences(preferenceName, Context.MODE_PRIVATE)
        val persisted = preferences.getString("refresh", null).orEmpty()
        assertFalse(persisted.contains("refresh-token-value"))
        assertEquals("refresh-token-value", store.read("refresh"))

        store.clear("refresh")
        assertNull(store.read("refresh"))
        context.deleteSharedPreferences(preferenceName)
    }
}
