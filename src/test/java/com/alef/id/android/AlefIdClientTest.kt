package com.alef.id.android

import android.app.Activity
import android.net.Uri
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.runBlocking
import net.openid.appauth.AuthorizationException
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.LooperMode

@RunWith(RobolectricTestRunner::class)
@LooperMode(LooperMode.Mode.LEGACY)
class AlefIdClientTest {
    private lateinit var server: MockWebServer
    private lateinit var store: FakeSecureValueStore
    private lateinit var client: AlefIdClient

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        store = FakeSecureValueStore()
        client = clientWith(server, store)
    }

    @After
    fun tearDown() {
        client.close()
        server.shutdown()
    }

    @Test
    fun `callback exchanges code with verifier and persists only refresh credential`() = runBlocking<Unit> {
        val (request, result) = authenticate()

        assertEquals("dashboard", result.returnTo)
        assertEquals("access-1", result.tokens.accessToken)
        assertEquals("user-123", result.tokens.idTokenClaims?.subject)
        val stored = store.snapshot().getValue("refresh-credential.v1")
        assertTrue(stored.contains("refresh-1"))
        assertFalse(store.snapshot().values.any { "access-1" in it })
        val tokenRequest = takeRequest("/token")
        val body = tokenRequest.body.readUtf8()
        assertTrue(body.contains("grant_type=authorization_code"))
        assertTrue(body.contains("code_verifier="))
        assertTrue(body.contains("client_id=android-public-client"))
        assertFalse(body.contains("client_secret"))
        assertEquals(request.codeVerifier, formValue(body, "code_verifier"))
    }

    @Test
    fun `browser cancellation clears transaction and late callback cannot succeed`() = runBlocking<Unit> {
        server.enqueueDiscovery()
        val request = client.prepareAuthorization(AlefLoginOptions())
        assertThrows(AlefIdException.AuthorizationCancelled::class.java) {
            runBlocking { client.handleAuthorizationResult(Activity.RESULT_CANCELED, null) }
        }
        assertThrows(AlefIdException.InvalidState::class.java) {
            runBlocking { client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(request, config().redirectUri)) }
        }
        assertEquals(1, server.requestCount)
    }

    @Test
    fun `programmatic cancellation rejects a late callback`() = runBlocking<Unit> {
        server.enqueueDiscovery()
        val request = client.prepareAuthorization(AlefLoginOptions())
        client.cancelAuthorization()
        assertThrows(AlefIdException.InvalidState::class.java) {
            runBlocking { client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(request, config().redirectUri)) }
        }
    }

    @Test
    fun `wrong state and callback replay fail closed`() = runBlocking<Unit> {
        server.enqueueDiscovery()
        val request = client.prepareAuthorization(AlefLoginOptions())
        assertThrows(AlefIdException.InvalidState::class.java) {
            runBlocking {
                client.handleAuthorizationResult(
                    Activity.RESULT_OK,
                    callbackIntent(request, config().redirectUri, state = "substituted-state"),
                )
            }
        }

        authenticate(enqueueDiscovery = false)
        assertThrows(AlefIdException.InvalidState::class.java) {
            runBlocking { client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(request, config().redirectUri)) }
        }
    }

    @Test
    fun `callback URI substitution is rejected before code exchange`() = runBlocking<Unit> {
        server.enqueueDiscovery()
        val request = client.prepareAuthorization(AlefLoginOptions())
        val substituted = Uri.parse("alefid://attacker.example/oauth/callback")
        assertThrows(AlefIdException.InvalidCallback::class.java) {
            runBlocking { client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(request, substituted)) }
        }
        assertEquals(1, server.requestCount)
    }

    @Test
    fun `provider denial is typed and consumes state`() = runBlocking<Unit> {
        server.enqueueDiscovery()
        val request = client.prepareAuthorization(AlefLoginOptions())
        val callback = config().redirectUri.buildUpon()
            .appendQueryParameter("error", "access_denied")
            .appendQueryParameter("state", request.state)
            .build()
        val intent = AuthorizationException.fromOAuthRedirect(callback).toIntent().setData(callback)
        val error = assertThrows(AlefIdException.AuthorizationDenied::class.java) {
            runBlocking { client.handleAuthorizationResult(Activity.RESULT_OK, intent) }
        }
        assertEquals("access_denied", error.providerError)
        assertThrows(AlefIdException.InvalidState::class.java) {
            runBlocking { client.handleAuthorizationResult(Activity.RESULT_OK, intent) }
        }
    }

    @Test
    fun `wrong ID token nonce is rejected and no session is accepted`() = runBlocking<Unit> {
        server.enqueueDiscovery()
        val request = client.prepareAuthorization(AlefLoginOptions())
        server.enqueueToken(server.url("/").toString(), "android-public-client", nonce = "wrong-nonce")
        assertThrows(AlefIdException.InvalidIdToken::class.java) {
            runBlocking { client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(request, config().redirectUri)) }
        }
        assertNull(client.currentTokens())
        assertNull(store.snapshot()["refresh-credential.v1"])
    }

    @Test
    fun `refresh rotates the secure credential and retains the validated session`() = runBlocking<Unit> {
        authenticate()
        takeRequest("/.well-known/openid-configuration")
        takeRequest("/token")
        server.enqueueToken(
            server.url("/").toString(),
            "android-public-client",
            nonce = "unused",
            accessToken = "access-2",
            refreshToken = "refresh-2",
            includeIdToken = false,
        )
        val refreshed = client.refresh()
        assertEquals("access-2", refreshed.accessToken)
        assertEquals("user-123", refreshed.idTokenClaims?.subject)
        assertTrue(store.snapshot().getValue("refresh-credential.v1").contains("refresh-2"))
        val request = takeRequest("/token")
        val body = request.body.readUtf8()
        assertTrue(body.contains("grant_type=refresh_token"))
        assertTrue(body.contains("refresh_token=refresh-1"))
        assertFalse(body.contains("client_secret"))
    }

    @Test
    fun `refresh can restore after process recreation without persisting access or ID tokens`() = runBlocking<Unit> {
        authenticate()
        val restored = clientWith(server, store)
        server.enqueueDiscovery()
        server.enqueueToken(
            server.url("/").toString(),
            "android-public-client",
            nonce = "unused",
            accessToken = "access-restored",
            refreshToken = "refresh-restored",
            includeIdToken = false,
        )
        val tokens = restored.refresh()
        assertEquals("access-restored", tokens.accessToken)
        assertNull(tokens.idToken)
        assertNull(tokens.idTokenClaims)
        restored.close()
    }

    @Test
    fun `UserInfo requires bearer token and matching subject`() = runBlocking<Unit> {
        authenticate()
        server.enqueue(MockResponse().setResponseCode(200).setBody("{\"sub\":\"user-123\",\"email\":\"person@example.com\"}"))
        val profile = client.getUserInfo()
        assertEquals("person@example.com", profile.email)
        val request = takeRequest("/userinfo")
        assertEquals("Bearer access-1", request.getHeader("Authorization"))

        server.enqueue(MockResponse().setResponseCode(200).setBody("{\"sub\":\"other-user\"}"))
        assertThrows(AlefIdException.UserInfo::class.java) { runBlocking { client.getUserInfo() } }
    }

    @Test
    fun `revoke sends the selected public-client token and clears local state`() = runBlocking<Unit> {
        authenticate()
        server.enqueue(MockResponse().setResponseCode(200))
        client.revoke(AlefTokenType.REFRESH_TOKEN)
        val request = takeRequest("/revoke")
        val body = request.body.readUtf8()
        assertTrue(body.contains("token=refresh-1"))
        assertTrue(body.contains("token_type_hint=refresh_token"))
        assertTrue(body.contains("client_id=android-public-client"))
        assertNull(client.currentTokens())
        assertNull(store.snapshot()["refresh-credential.v1"])
    }

    @Test
    fun `logout clears local state even when revocation fails`() = runBlocking<Unit> {
        authenticate()
        server.enqueue(MockResponse().setResponseCode(500).setBody("{\"error\":\"temporarily_unavailable\"}"))
        assertThrows(AlefIdException.Logout::class.java) { runBlocking { client.logout() } }
        assertNull(client.currentTokens())
        assertFalse(store.snapshot().containsKey("refresh-credential.v1"))
        assertThrows(AlefIdException.MissingToken::class.java) { runBlocking { client.refresh() } }
    }

    @Test
    fun `local logout skips the network`() = runBlocking<Unit> {
        authenticate()
        val requests = server.requestCount
        store.write("end-session-state.v1", "pending-logout-state")
        client.logout(revoke = false)
        assertEquals(requests, server.requestCount)
        assertNull(client.currentTokens())
        assertEquals("pending-logout-state", store.snapshot()["end-session-state.v1"])
    }

    private suspend fun authenticate(enqueueDiscovery: Boolean = true): Pair<net.openid.appauth.AuthorizationRequest, AlefCallbackResult> {
        if (enqueueDiscovery) server.enqueueDiscovery()
        val request = client.prepareAuthorization(AlefLoginOptions(returnTo = "dashboard"))
        server.enqueueToken(server.url("/").toString(), "android-public-client", request.nonce!!)
        val result = client.handleAuthorizationResult(
            Activity.RESULT_OK,
            callbackIntent(request, config().redirectUri),
        )
        return request to result
    }

    private fun config(): AlefIdConfig = client.config

    private fun clientWith(server: MockWebServer, store: FakeSecureValueStore): AlefIdClient =
        newTestClient(server, store)

    private fun takeRequest(path: String): RecordedRequest {
        while (true) {
            val request = server.takeRequest(2, TimeUnit.SECONDS)
                ?: throw AssertionError("Timed out waiting for $path")
            if (request.path == path) return request
        }
    }

    private fun formValue(body: String, name: String): String = body.split("&")
        .first { it.startsWith("$name=") }
        .substringAfter('=')
}
