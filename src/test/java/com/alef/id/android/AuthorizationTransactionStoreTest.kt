package com.alef.id.android

import android.net.Uri
import net.openid.appauth.AuthorizationRequest
import net.openid.appauth.AuthorizationServiceConfiguration
import net.openid.appauth.ResponseTypeValues
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class AuthorizationTransactionStoreTest {
    @Test
    fun `state is single use and expires`() {
        val store = FakeSecureValueStore()
        var now = 1_000_000L
        val transactions = AuthorizationTransactionStore(store) { now }
        val config = config()
        val request = request(config)
        transactions.write(request, "dashboard")

        transactions.consume(request.state, config)
        assertThrows(AlefIdException.InvalidState::class.java) { transactions.consume(request.state, config) }

        transactions.write(request, null)
        now += config.authorizationTtlMillis + 1
        assertThrows(AlefIdException.InvalidState::class.java) { transactions.consume(request.state, config) }
        assertNull(store.snapshot()["authorization.transaction.v1"])
    }

    @Test
    fun `cancel clears the pending transaction and rejects a late callback`() {
        val store = FakeSecureValueStore()
        val transactions = AuthorizationTransactionStore(store)
        val config = config()
        val request = request(config)
        transactions.write(request, null)
        transactions.clear()
        assertThrows(AlefIdException.InvalidState::class.java) { transactions.consume(request.state, config) }
    }

    private fun config() = AlefIdConfig(
        Uri.parse("https://identity.example.com"),
        "client",
        Uri.parse("alefid://app/callback"),
    )

    private fun request(config: AlefIdConfig): AuthorizationRequest = AuthorizationRequest.Builder(
        AuthorizationServiceConfiguration(
            Uri.parse("https://identity.example.com/authorize"),
            Uri.parse("https://identity.example.com/token"),
        ),
        config.clientId,
        ResponseTypeValues.CODE,
        config.redirectUri,
    ).setState("state").setNonce("nonce").build()
}
