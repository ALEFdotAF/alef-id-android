package com.alef.id.android

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import java.io.Closeable
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.suspendCancellableCoroutine
import net.openid.appauth.AuthorizationException
import net.openid.appauth.AuthorizationRequest
import net.openid.appauth.AuthorizationResponse
import net.openid.appauth.AuthorizationService
import net.openid.appauth.AuthorizationServiceConfiguration
import net.openid.appauth.EndSessionRequest
import net.openid.appauth.EndSessionResponse
import net.openid.appauth.TokenRequest
import net.openid.appauth.TokenResponse

class AlefIdClient @JvmOverloads constructor(
    context: Context,
    val config: AlefIdConfig,
) : Closeable {
    private val applicationContext = context.applicationContext
    private var secureValues = KeystoreValueStore(applicationContext)
    private var transactions = AuthorizationTransactionStore(secureValues)
    private var refreshCredentials = RefreshCredentialStore(secureValues)
    private val service = AuthorizationService(applicationContext)
    private val requestFactory = AuthorizationRequestFactory()
    private val http = HttpClient(config.requestTimeoutMillis)
    private var sessions = SessionMapper(NimbusIdTokenValidator())
    private val discoveryMutex = Mutex()
    private val refreshMutex = Mutex()
    private var discovered: AuthorizationServiceConfiguration? = null
    private var session: Session? = null
    private var completedRefreshToken: String? = null
    private var closed = false

    internal constructor(
        context: Context,
        config: AlefIdConfig,
        secureStore: SecureValueStore,
        idTokenValidator: IdTokenValidator,
        clock: () -> Long = System::currentTimeMillis,
    ) : this(context, config) {
        secureValues = secureStore
        transactions = AuthorizationTransactionStore(secureStore, clock)
        refreshCredentials = RefreshCredentialStore(secureStore)
        sessions = SessionMapper(idTokenValidator, clock)
    }

    suspend fun createAuthorizationIntent(options: AlefLoginOptions = AlefLoginOptions()): Intent {
        ensureOpen()
        val request = prepareAuthorization(options)
        return try {
            service.getAuthorizationRequestIntent(request)
        } catch (error: ActivityNotFoundException) {
            transactions.clear()
            throw AlefIdException.BrowserUnavailable(error)
        }
    }

    internal suspend fun prepareAuthorization(options: AlefLoginOptions): AuthorizationRequest {
        val existing = transactions.read()
        if (existing != null) {
            transactions.clear()
            throw AlefIdException.AuthorizationFailed()
        }
        val configuration = configuration()
        val request = try {
            requestFactory.create(configuration, config, options)
        } catch (error: IllegalArgumentException) {
            throw AlefIdException.Configuration("The authorization options are invalid", error)
        }
        transactions.write(request, options.returnTo)
        return request
    }

    fun cancelAuthorization() {
        ensureOpen()
        transactions.clear()
    }

    suspend fun handleAuthorizationResult(resultCode: Int, data: Intent?): AlefCallbackResult {
        ensureOpen()
        try {
            if (resultCode != Activity.RESULT_OK || data == null) {
                throw AlefIdException.AuthorizationCancelled()
            }
            val callbackUri = data.data ?: throw AlefIdException.InvalidCallback("The callback URI is missing")
            CallbackUriValidator.validate(callbackUri, config.redirectUri)
            val authorizationError = AuthorizationException.fromIntent(data)
            val response = AuthorizationResponse.fromIntent(data)
            val state = response?.state ?: callbackUri.getQueryParameter("state")
            val pending = transactions.consume(state, config)
            if (authorizationError != null) throw authorizationError.toAlefAuthorizationError()
            if (response == null || response.authorizationCode.isNullOrEmpty()) {
                throw AlefIdException.InvalidCallback("The callback is missing its authorization code")
            }
            if (response.request.redirectUri != config.redirectUri || response.request.nonce != pending.request.nonce) {
                throw AlefIdException.InvalidCallback("The callback request was substituted")
            }
            val configuration = configuration()
            val tokenResponse = try {
                performTokenRequest(response.createTokenExchangeRequest())
            } catch (error: AuthorizationException) {
                if (error == AuthorizationException.GeneralErrors.ID_TOKEN_PARSING_ERROR ||
                    error == AuthorizationException.GeneralErrors.ID_TOKEN_VALIDATION_ERROR
                ) {
                    throw AlefIdException.InvalidIdToken(error)
                }
                throw AlefIdException.TokenExchange(error.safeProviderError(), error)
            }
            val mapped = sessions.map(
                response = tokenResponse,
                config = config,
                configuration = configuration,
                expectedNonce = pending.request.nonce,
            )
            acceptSession(mapped, pending.request.nonce)
            return AlefCallbackResult(mapped.tokens, pending.returnTo)
        } catch (error: Throwable) {
            transactions.clear()
            if (error is AuthorizationException) throw error.toAlefAuthorizationError()
            if (error is IllegalArgumentException) throw AlefIdException.InvalidCallback()
            throw error
        }
    }

    fun currentTokens(): AlefTokens? {
        ensureOpen()
        return session?.tokens
    }

    suspend fun getUserInfo(): AlefProfile {
        ensureOpen()
        val tokens = session?.tokens
            ?: throw AlefIdException.MissingToken("An access token is required for UserInfo")
        val configuration = configuration()
        val endpoint = configuration.discoveryDoc?.userinfoEndpoint ?: throw AlefIdException.Discovery()
        val result = try {
            http.getJson(endpoint, tokens.accessToken)
        } catch (error: CancellationException) {
            throw error
        } catch (error: AlefIdException) {
            throw AlefIdException.UserInfo(cause = error)
        } catch (error: Exception) {
            throw AlefIdException.UserInfo(cause = error)
        }
        if (result.status !in 200..299) throw AlefIdException.UserInfo(result.status)
        val profile = try {
            http.jsonObject(result).toStringAnyMap()
        } catch (error: Exception) {
            throw AlefIdException.UserInfo(cause = error)
        }
        val subject = profile["sub"] as? String
        val expectedSubject = tokens.idTokenClaims?.subject
        if (subject.isNullOrEmpty() || expectedSubject != null && subject != expectedSubject) {
            throw AlefIdException.UserInfo()
        }
        return AlefProfile(subject, profile)
    }

    suspend fun refresh(): AlefTokens {
        ensureOpen()
        val stored = refreshCredentials.read()
        val originalRefreshToken = session?.refreshToken ?: stored?.token
            ?: throw AlefIdException.MissingToken("A refresh token is required for explicit refresh")
        refreshMutex.withLock {
            val current = session
            if (current != null && completedRefreshToken == originalRefreshToken) return current.tokens
            try {
                val configuration = configuration()
                val request = TokenRequest.Builder(configuration, config.clientId)
                    .setGrantType(TokenRequest.GRANT_TYPE_REFRESH_TOKEN)
                    .setRefreshToken(originalRefreshToken)
                    .build()
                val response = try {
                    performTokenRequest(request)
                } catch (error: AuthorizationException) {
                    if (error.error == "invalid_grant") clearLocalState()
                    throw AlefIdException.Refresh(error.safeProviderError(), error)
                }
                val expectedNonce = current?.tokens?.idTokenClaims?.nonce ?: stored?.nonce
                    ?: throw AlefIdException.MissingToken("A validated nonce is required to restore a session")
                val fallbackScopes = current?.tokens?.scopes ?: stored?.scopes ?: config.scopes.mapTo(linkedSetOf(), AlefScope::wireValue)
                val mapped = sessions.map(
                    response = response,
                    config = config,
                    configuration = configuration,
                    expectedNonce = expectedNonce,
                    previous = current,
                    fallbackScopes = fallbackScopes,
                    requireIdToken = false,
                )
                acceptSession(mapped, expectedNonce)
                completedRefreshToken = originalRefreshToken
                return mapped.tokens
            } catch (error: CancellationException) {
                throw error
            } catch (error: AlefIdException) {
                throw error
            } catch (error: Exception) {
                throw AlefIdException.Refresh(cause = error)
            }
        }
        error("Unreachable")
    }

    suspend fun revoke(tokenType: AlefTokenType = AlefTokenType.ACCESS_TOKEN) {
        ensureOpen()
        val token = tokenForRevocation(tokenType) ?: return
        revokeRemote(token, tokenType)
        clearLocalState()
    }

    suspend fun logout(revoke: Boolean = true) {
        ensureOpen()
        try {
            if (revoke) {
                val type = if (session?.refreshToken != null || refreshCredentials.read() != null) {
                    AlefTokenType.REFRESH_TOKEN
                } else {
                    AlefTokenType.ACCESS_TOKEN
                }
                tokenForRevocation(type)?.let { revokeRemote(it, type) }
            }
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            throw AlefIdException.Logout(error)
        } finally {
            clearLocalState()
        }
    }

    suspend fun createEndSessionIntent(postLogoutRedirectUri: Uri? = null): Intent? {
        ensureOpen()
        val configuration = configuration()
        if (configuration.endSessionEndpoint == null) return null
        val idToken = session?.tokens?.idToken
            ?: throw AlefIdException.MissingToken("An ID token is required for RP-initiated logout")
        postLogoutRedirectUri?.let { requireValidRedirect(it, "postLogoutRedirectUri") }
        val request = EndSessionRequest.Builder(configuration)
            .setIdTokenHint(idToken)
            .setPostLogoutRedirectUri(postLogoutRedirectUri)
            .build()
        secureValues.write(END_SESSION_STATE_KEY, request.state)
        return try {
            service.getEndSessionRequestIntent(request)
        } catch (error: ActivityNotFoundException) {
            secureValues.clear(END_SESSION_STATE_KEY)
            throw AlefIdException.BrowserUnavailable(error)
        }
    }

    fun handleEndSessionResult(resultCode: Int, data: Intent?) {
        ensureOpen()
        try {
            if (resultCode != Activity.RESULT_OK || data == null) {
                throw AlefIdException.AuthorizationCancelled()
            }
            val error = AuthorizationException.fromIntent(data)
            if (error != null) throw error.toAlefAuthorizationError()
            val response = EndSessionResponse.fromIntent(data) ?: throw AlefIdException.InvalidCallback()
            val expectedState = secureValues.read(END_SESSION_STATE_KEY)
            if (expectedState == null || response.state != expectedState) throw AlefIdException.InvalidState()
        } catch (error: IllegalArgumentException) {
            throw AlefIdException.InvalidCallback()
        } finally {
            secureValues.clear(END_SESSION_STATE_KEY)
        }
    }

    override fun close() {
        if (closed) return
        closed = true
        service.dispose()
    }

    private suspend fun configuration(): AuthorizationServiceConfiguration {
        ensureOpen()
        discovered?.let { return it }
        return discoveryMutex.withLock {
            discovered?.let { return@withLock it }
            val fetched = suspendCancellableCoroutine<AuthorizationServiceConfiguration> { continuation ->
                AuthorizationServiceConfiguration.fetchFromIssuer(config.issuer) { configuration, error ->
                    if (!continuation.isActive) return@fetchFromIssuer
                    when {
                        configuration != null -> continuation.resume(configuration)
                        else -> continuation.resumeWithException(AlefIdException.Discovery(error))
                    }
                }
            }
            DiscoveryValidator.validate(fetched, config)
            discovered = fetched
            fetched
        }
    }

    private suspend fun performTokenRequest(request: TokenRequest): TokenResponse =
        suspendCancellableCoroutine { continuation ->
            service.performTokenRequest(request) { response, error ->
                if (!continuation.isActive) return@performTokenRequest
                when {
                    response != null -> continuation.resume(response)
                    error != null -> continuation.resumeWithException(error)
                    else -> continuation.resumeWithException(AlefIdException.InvalidTokenResponse())
                }
            }
        }

    private fun acceptSession(mapped: Session, expectedNonce: String) {
        if (config.persistRefreshToken) {
            mapped.refreshToken?.let {
                refreshCredentials.write(StoredRefreshCredential(it, expectedNonce, mapped.tokens.scopes))
            }
        } else {
            refreshCredentials.clear()
        }
        session = mapped
    }

    private fun tokenForRevocation(type: AlefTokenType): String? = when (type) {
        AlefTokenType.ACCESS_TOKEN -> session?.tokens?.accessToken
        AlefTokenType.REFRESH_TOKEN -> session?.refreshToken ?: refreshCredentials.read()?.token
    }

    private suspend fun revokeRemote(token: String, type: AlefTokenType) {
        val configuration = configuration()
        val endpoint = configuration.discoveryDoc?.docJson?.optString("revocation_endpoint")
            ?.takeIf(String::isNotBlank)
            ?: throw AlefIdException.Revocation()
        val result = try {
            http.postForm(
                Uri.parse(endpoint),
                mapOf("token" to token, "token_type_hint" to type.wireValue, "client_id" to config.clientId),
            )
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            throw AlefIdException.Revocation(cause = error)
        }
        if (result.status !in 200..299) {
            val providerError = try {
                http.jsonObject(result).optString("error").takeIf { Regex("^[A-Za-z0-9_-]{1,128}$").matches(it) }
            } catch (_: Exception) {
                null
            }
            throw AlefIdException.Revocation(providerError, result.status)
        }
    }

    private fun clearLocalState() {
        session = null
        completedRefreshToken = null
        refreshCredentials.clear()
        transactions.clear()
    }

    private fun ensureOpen() {
        if (closed) throw AlefIdException.ClientClosed()
    }

    private companion object {
        const val END_SESSION_STATE_KEY = "end-session-state.v1"
    }
}
