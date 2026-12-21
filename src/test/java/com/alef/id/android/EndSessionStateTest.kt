package com.alef.id.android

import android.app.Activity
import android.net.Uri
import net.openid.appauth.AuthorizationServiceConfiguration
import net.openid.appauth.EndSessionRequest
import net.openid.appauth.EndSessionResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class EndSessionStateTest {
    @Test
    fun `end-session state is validated and single use`() {
        val server = MockWebServer()
        server.start()
        val store = FakeSecureValueStore()
        val client = newTestClient(server, store)
        store.write("end-session-state.v1", "logout-state")
        val request = EndSessionRequest.Builder(
            AuthorizationServiceConfiguration(
                Uri.parse("https://identity.example.com/authorize"),
                Uri.parse("https://identity.example.com/token"),
                null,
                Uri.parse("https://identity.example.com/logout"),
            ),
        ).setState("logout-state").build()
        val intent = EndSessionResponse.Builder(request).setState("logout-state").build().toIntent()

        client.handleEndSessionResult(Activity.RESULT_OK, intent)
        assertNull(store.snapshot()["end-session-state.v1"])
        assertThrows(AlefIdException.InvalidState::class.java) {
            client.handleEndSessionResult(Activity.RESULT_OK, intent)
        }
        client.close()
        server.shutdown()
    }

    @Test
    fun `end-session cancellation clears pending state`() {
        val server = MockWebServer()
        server.start()
        val store = FakeSecureValueStore()
        val client = newTestClient(server, store)
        store.write("end-session-state.v1", "logout-state")
        assertThrows(AlefIdException.AuthorizationCancelled::class.java) {
            client.handleEndSessionResult(Activity.RESULT_CANCELED, null)
        }
        assertNull(store.snapshot()["end-session-state.v1"])
        client.close()
        server.shutdown()
    }
}
