package com.alef.id.android

import android.app.Activity
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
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
class AlefIdClientSecurityTest {
    private lateinit var server: MockWebServer
    private lateinit var store: FakeSecureValueStore
    private lateinit var client: AlefIdClient

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        store = FakeSecureValueStore()
        client = newTestClient(server, store)
    }

    @After
    fun tearDown() {
        client.close()
        server.shutdown()
    }

    @Test
    fun `JWKS redirect is rejected and the redirect target is not contacted`() = runBlocking<Unit> {
        val redirected = MockWebServer()
        redirected.start()
        try {
            client.close()
            client = newTestClientWithRealValidator(server, store)
            server.enqueueDiscovery(jwksUri = server.url("/jwks").toString())
            val request = client.prepareAuthorization(AlefLoginOptions())
            server.enqueue(
                MockResponse().setResponseCode(200).setHeader("Content-Type", "application/json")
                    .setBody(tokenJson(server.url("/").toString(), "android-public-client", request.nonce!!)),
            )
            server.enqueue(
                MockResponse().setResponseCode(302).setHeader("Location", redirected.url("/jwks").toString()),
            )
            redirected.enqueueJwks()
            assertThrows(AlefIdException.InvalidIdToken::class.java) {
                runBlocking {
                    client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(request, client.config.redirectUri))
                }
            }
            assertEquals(0, redirected.requestCount)
            assertNull(client.currentTokens())
        } finally {
            redirected.shutdown()
        }
    }

    @Test
    fun `login rejects missing empty whitespace and non-string ID token subjects`() = runBlocking<Unit> {
        client.close()
        client = newTestClientWithRealValidator(server, store)
        val issuer = server.url("/").toString()
        server.enqueueDiscovery()
        val builders = listOf<(String) -> String>(
            { nonce -> TestTokens.idToken(issuer, "android-public-client", nonce = nonce, includeSubject = false) },
            { nonce -> TestTokens.idToken(issuer, "android-public-client", nonce = nonce, subjectClaim = "") },
            { nonce -> TestTokens.idToken(issuer, "android-public-client", nonce = nonce, subjectClaim = "   ") },
            { nonce -> TestTokens.idToken(issuer, "android-public-client", nonce = nonce, subjectClaim = 99) },
        )
        for (buildToken in builders) {
            val request = client.prepareAuthorization(AlefLoginOptions())
            val requestNonce = request.nonce!!
            val idToken = buildToken(requestNonce)
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(recorded: RecordedRequest): MockResponse {
                    val path = recorded.path.orEmpty()
                    return when {
                        path.contains("openid-configuration") -> MockResponse().setResponseCode(200)
                            .setHeader("Content-Type", "application/json")
                            .setBody(server.discoveryJson().toString())
                        path.startsWith("/jwks") -> MockResponse().setResponseCode(200)
                            .setHeader("Content-Type", "application/json")
                            .setBody(jwksJson())
                        path.startsWith("/token") -> MockResponse().setResponseCode(200)
                            .setHeader("Content-Type", "application/json")
                            .setBody(tokenJson(issuer, "android-public-client", requestNonce, idToken = idToken))
                        else -> MockResponse().setResponseCode(404)
                    }
                }
            }
            assertThrows(AlefIdException.InvalidIdToken::class.java) {
                runBlocking {
                    client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(request, client.config.redirectUri))
                }
            }
            assertNull(client.currentTokens())
        }
    }

    @Test
    fun `logout during in-flight refresh discards the refresh result`() = runBlocking<Unit> {
        authenticate()
        server.dispatcher = tokenDispatcher(
            refreshResponse = MockResponse().setResponseCode(200).setHeader("Content-Type", "application/json")
                .setBody(tokenJson(server.url("/").toString(), "android-public-client", "unused", accessToken = "access-stale", refreshToken = "refresh-stale", includeIdToken = false))
                .setBodyDelay(2, TimeUnit.SECONDS),
        )
        val logoutThread = thread {
            Thread.sleep(400)
            runBlocking { client.logout(revoke = false) }
        }
        val result = runCatching { client.refresh() }
        logoutThread.join(5_000)
        assertTrue(result.isFailure)
        assertNull(client.currentTokens())
        assertNull(store.snapshot()["refresh-credential.v1"])
    }

    @Test
    fun `new sign-in during in-flight refresh keeps the new session`() = runBlocking<Unit> {
        authenticate()
        val nonce = AtomicReference("unused")
        server.dispatcher = tokenDispatcher(
            nonce = nonce,
            refreshResponse = MockResponse().setResponseCode(200).setHeader("Content-Type", "application/json")
                .setBody(tokenJson(server.url("/").toString(), "android-public-client", "unused", accessToken = "access-stale", refreshToken = "refresh-stale", includeIdToken = false))
                .setBodyDelay(2, TimeUnit.SECONDS),
            loginAccessToken = "access-new",
            loginRefreshToken = "refresh-new",
            loginSubject = "user-456",
        )
        val refreshThread = thread {
            runBlocking { runCatching { client.refresh() } }
        }
        Thread.sleep(400)
        val request = client.prepareAuthorization(AlefLoginOptions())
        nonce.set(request.nonce!!)
        val signedIn = client.handleAuthorizationResult(
            Activity.RESULT_OK,
            callbackIntent(request, client.config.redirectUri),
        )
        refreshThread.join(5_000)
        assertEquals("access-new", signedIn.tokens.accessToken)
        assertEquals("access-new", client.currentTokens()?.accessToken)
        assertEquals("user-456", client.currentTokens()?.idTokenClaims?.subject)
        assertTrue(store.snapshot().getValue("refresh-credential.v1").contains("refresh-new"))
    }

    @Test
    fun `stale invalid_grant after a new sign-in does not delete the new credential`() = runBlocking<Unit> {
        authenticate()
        val nonce = AtomicReference("unused")
        server.dispatcher = tokenDispatcher(
            nonce = nonce,
            refreshResponse = MockResponse().setResponseCode(400).setHeader("Content-Type", "application/json")
                .setBody("{\"error\":\"invalid_grant\"}")
                .setBodyDelay(2, TimeUnit.SECONDS),
            loginAccessToken = "access-new",
            loginRefreshToken = "refresh-new",
        )
        val refreshThread = thread {
            runBlocking { runCatching { client.refresh() } }
        }
        Thread.sleep(400)
        val request = client.prepareAuthorization(AlefLoginOptions())
        nonce.set(request.nonce!!)
        client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(request, client.config.redirectUri))
        refreshThread.join(5_000)
        assertEquals("access-new", client.currentTokens()?.accessToken)
        assertTrue(store.snapshot().getValue("refresh-credential.v1").contains("refresh-new"))
    }

    @Test
    fun `restore without ID token binds UserInfo to the stored subject`() = runBlocking<Unit> {
        authenticate()
        client.close()
        client = newTestClient(server, store)
        server.enqueueDiscovery()
        server.enqueueToken(
            server.url("/").toString(),
            "android-public-client",
            nonce = "unused",
            accessToken = "access-restored",
            refreshToken = "refresh-restored",
            includeIdToken = false,
        )
        val tokens = client.refresh()
        assertNull(tokens.idTokenClaims)
        server.enqueue(MockResponse().setResponseCode(200).setBody("{\"sub\":\"other-user\"}"))
        assertThrows(AlefIdException.UserInfo::class.java) { runBlocking { client.getUserInfo() } }
        server.enqueue(MockResponse().setResponseCode(200).setBody("{\"sub\":\"user-123\",\"email\":\"person@example.com\"}"))
        val profile = client.getUserInfo()
        assertEquals("user-123", profile.subject)
    }

    @Test
    fun `refreshed ID token with a different subject is rejected`() = runBlocking<Unit> {
        authenticate()
        val nonce = client.currentTokens()?.idTokenClaims?.nonce ?: error("missing nonce")
        server.enqueue(
            MockResponse().setResponseCode(200).setHeader("Content-Type", "application/json").setBody(
                tokenJson(
                    server.url("/").toString(),
                    "android-public-client",
                    nonce,
                    accessToken = "access-2",
                    refreshToken = "refresh-2",
                    subject = "other-user",
                ),
            ),
        )
        assertThrows(AlefIdException.InvalidIdToken::class.java) { runBlocking { client.refresh() } }
        assertEquals("access-1", client.currentTokens()?.accessToken)
        assertTrue(store.snapshot().getValue("refresh-credential.v1").contains("refresh-1"))
    }

    @Test
    fun `offline_access login without a refresh token fails and keeps the previous credential`() = runBlocking<Unit> {
        authenticate()
        val previous = store.snapshot().getValue("refresh-credential.v1")
        val request = client.prepareAuthorization(AlefLoginOptions())
        server.enqueueToken(
            server.url("/").toString(),
            "android-public-client",
            nonce = request.nonce!!,
            accessToken = "access-2",
            refreshToken = null,
        )
        assertThrows(AlefIdException.InvalidTokenResponse::class.java) {
            runBlocking { client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(request, client.config.redirectUri)) }
        }
        assertEquals("access-1", client.currentTokens()?.accessToken)
        assertEquals(previous, store.snapshot()["refresh-credential.v1"])
    }

    @Test
    fun `failed re-login keeps the previous stored credential`() = runBlocking<Unit> {
        authenticate()
        val previous = store.snapshot().getValue("refresh-credential.v1")
        val request = client.prepareAuthorization(AlefLoginOptions())
        server.enqueueToken(
            server.url("/").toString(),
            "android-public-client",
            nonce = "wrong-nonce",
            accessToken = "access-2",
            refreshToken = "refresh-2",
        )
        assertThrows(AlefIdException.InvalidIdToken::class.java) {
            runBlocking { client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(request, client.config.redirectUri)) }
        }
        assertEquals(previous, store.snapshot()["refresh-credential.v1"])
        assertEquals("access-1", client.currentTokens()?.accessToken)

        val second = client.prepareAuthorization(AlefLoginOptions())
        server.enqueue(MockResponse().setResponseCode(400).setBody("{\"error\":\"invalid_grant\"}"))
        assertThrows(AlefIdException.TokenExchange::class.java) {
            runBlocking { client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(second, client.config.redirectUri)) }
        }
        assertEquals(previous, store.snapshot()["refresh-credential.v1"])
        assertEquals("access-1", client.currentTokens()?.accessToken)
    }

    @Test
    fun `refresh that omits refresh_token keeps the previous token including after recreation`() = runBlocking<Unit> {
        authenticate()
        server.enqueueToken(
            server.url("/").toString(),
            "android-public-client",
            nonce = "unused",
            accessToken = "access-2",
            refreshToken = null,
            includeIdToken = false,
        )
        client.refresh()
        assertTrue(store.snapshot().getValue("refresh-credential.v1").contains("refresh-1"))

        client.close()
        client = newTestClient(server, store)
        server.enqueueDiscovery()
        server.enqueueToken(
            server.url("/").toString(),
            "android-public-client",
            nonce = "unused",
            accessToken = "access-restored",
            refreshToken = null,
            includeIdToken = false,
        )
        client.refresh()
        assertTrue(store.snapshot().getValue("refresh-credential.v1").contains("refresh-1"))
        server.enqueueToken(
            server.url("/").toString(),
            "android-public-client",
            nonce = "unused",
            accessToken = "access-3",
            refreshToken = null,
            includeIdToken = false,
        )
        client.refresh()
        val body = takeRequest("/token").body.readUtf8()
        // Drain earlier token requests first.
        assertNotNull(body)
        assertTrue(store.snapshot().getValue("refresh-credential.v1").contains("refresh-1"))
    }

    @Test
    fun `refresh keeps the previous ID token when omitted and validates a returned ID token`() = runBlocking<Unit> {
        authenticate()
        val previousIdToken = client.currentTokens()?.idToken
        server.enqueueToken(
            server.url("/").toString(),
            "android-public-client",
            nonce = "unused",
            accessToken = "access-2",
            refreshToken = "refresh-2",
            includeIdToken = false,
        )
        val refreshed = client.refresh()
        assertEquals(previousIdToken, refreshed.idToken)
        assertEquals("user-123", refreshed.idTokenClaims?.subject)

        val nonce = refreshed.idTokenClaims?.nonce ?: error("missing nonce")
        server.enqueueToken(
            server.url("/").toString(),
            "android-public-client",
            nonce = "wrong-nonce",
            accessToken = "access-3",
            refreshToken = "refresh-3",
        )
        assertThrows(AlefIdException.InvalidIdToken::class.java) { runBlocking { client.refresh() } }
        assertEquals("access-2", client.currentTokens()?.accessToken)

        server.enqueueToken(
            server.url("/").toString(),
            "android-public-client",
            nonce = nonce,
            accessToken = "access-4",
            refreshToken = "refresh-4",
        )
        val validated = client.refresh()
        assertEquals("access-4", validated.accessToken)
        assertEquals("user-123", validated.idTokenClaims?.subject)
    }

    @Test
    fun `callback issuer mismatch or duplicate is rejected`() = runBlocking<Unit> {
        server.enqueueDiscovery()
        val mismatch = client.prepareAuthorization(AlefLoginOptions())
        assertThrows(AlefIdException.InvalidCallback::class.java) {
            runBlocking {
                client.handleAuthorizationResult(
                    Activity.RESULT_OK,
                    callbackIntent(mismatch, client.config.redirectUri, iss = "https://attacker.example"),
                )
            }
        }

        val duplicate = client.prepareAuthorization(AlefLoginOptions())
        assertThrows(AlefIdException.InvalidCallback::class.java) {
            runBlocking {
                client.handleAuthorizationResult(
                    Activity.RESULT_OK,
                    callbackIntent(
                        duplicate,
                        client.config.redirectUri,
                        iss = client.config.issuer.toString(),
                        duplicateIss = true,
                    ),
                )
            }
        }
        assertEquals(1, server.requestCount)
    }

    @Test
    fun `second prepareAuthorization keeps the first pending transaction`() = runBlocking<Unit> {
        server.enqueueDiscovery()
        val first = client.prepareAuthorization(AlefLoginOptions(returnTo = "dashboard"))
        assertThrows(AlefIdException.AuthorizationFailed::class.java) {
            runBlocking { client.prepareAuthorization(AlefLoginOptions(returnTo = "other")) }
        }
        server.enqueueToken(server.url("/").toString(), "android-public-client", first.nonce!!)
        val result = client.handleAuthorizationResult(
            Activity.RESULT_OK,
            callbackIntent(first, client.config.redirectUri),
        )
        assertEquals("dashboard", result.returnTo)
        assertEquals("access-1", result.tokens.accessToken)
    }

    private suspend fun authenticate() {
        server.enqueueDiscovery()
        val request = client.prepareAuthorization(AlefLoginOptions(returnTo = "dashboard"))
        server.enqueueToken(server.url("/").toString(), "android-public-client", request.nonce!!)
        client.handleAuthorizationResult(Activity.RESULT_OK, callbackIntent(request, client.config.redirectUri))
        takeRequest("/.well-known/openid-configuration")
        takeRequest("/token")
    }

    private fun takeRequest(path: String): okhttp3.mockwebserver.RecordedRequest {
        while (true) {
            val request = server.takeRequest(2, TimeUnit.SECONDS)
                ?: throw AssertionError("Timed out waiting for $path")
            if (request.path == path) return request
        }
    }

    private fun tokenDispatcher(
        refreshResponse: MockResponse,
        nonce: AtomicReference<String> = AtomicReference("unused"),
        loginAccessToken: String = "access-new",
        loginRefreshToken: String = "refresh-new",
        loginSubject: String = "user-123",
    ): Dispatcher = object : Dispatcher() {
        override fun dispatch(request: RecordedRequest): MockResponse {
            val path = request.path.orEmpty()
            val body = request.body.readUtf8()
            val refreshGrant = body.contains("grant_type=refresh_token") ||
                (body.contains("refresh_token=") && !body.contains("authorization_code"))
            return when {
                path.contains("openid-configuration") -> MockResponse().setResponseCode(200)
                    .setHeader("Content-Type", "application/json")
                    .setBody(server.discoveryJson().toString())
                path.startsWith("/revoke") -> MockResponse().setResponseCode(200)
                path.startsWith("/token") && refreshGrant -> refreshResponse
                path.startsWith("/token") -> MockResponse().setResponseCode(200)
                    .setHeader("Content-Type", "application/json")
                    .setBody(
                        tokenJson(
                            server.url("/").toString(),
                            "android-public-client",
                            nonce.get(),
                            accessToken = loginAccessToken,
                            refreshToken = loginRefreshToken,
                            subject = loginSubject,
                        ),
                    )
                else -> MockResponse().setResponseCode(404)
            }
        }
    }
}
