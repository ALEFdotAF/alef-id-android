package com.alef.id.android

import net.openid.appauth.AuthorizationRequest
import org.json.JSONObject

internal data class PendingAuthorization(
    val request: AuthorizationRequest,
    val createdAtEpochMillis: Long,
    val returnTo: String?,
)

internal class AuthorizationTransactionStore(
    private val store: SecureValueStore,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    @Synchronized
    fun read(): PendingAuthorization? {
        val serialized = store.read(KEY) ?: return null
        return try {
            val json = JSONObject(serialized)
            PendingAuthorization(
                request = AuthorizationRequest.jsonDeserialize(json.getJSONObject("request")),
                createdAtEpochMillis = json.getLong("createdAt"),
                returnTo = if (json.has("returnTo")) json.getString("returnTo") else null,
            )
        } catch (_: Exception) {
            store.clear(KEY)
            null
        }
    }

    @Synchronized
    fun write(request: AuthorizationRequest, returnTo: String?): PendingAuthorization {
        val pending = PendingAuthorization(request, clock(), returnTo)
        val json = JSONObject()
            .put("request", request.jsonSerialize())
            .put("createdAt", pending.createdAtEpochMillis)
        returnTo?.let { json.put("returnTo", it) }
        store.write(KEY, json.toString())
        return pending
    }

    @Synchronized
    fun consume(state: String?, config: AlefIdConfig): PendingAuthorization {
        val pending = read() ?: throw AlefIdException.InvalidState()
        store.clear(KEY)
        val now = clock()
        if (state.isNullOrEmpty() || pending.request.state != state ||
            pending.request.redirectUri != config.redirectUri ||
            now - pending.createdAtEpochMillis > config.authorizationTtlMillis ||
            pending.createdAtEpochMillis > now + FUTURE_TOLERANCE_MILLIS
        ) {
            throw AlefIdException.InvalidState()
        }
        return pending
    }

    @Synchronized
    fun isExpired(pending: PendingAuthorization, config: AlefIdConfig): Boolean {
        val now = clock()
        return now - pending.createdAtEpochMillis > config.authorizationTtlMillis ||
            pending.createdAtEpochMillis > now + FUTURE_TOLERANCE_MILLIS
    }

    @Synchronized
    fun clear() = store.clear(KEY)

    private companion object {
        const val KEY = "authorization.transaction.v1"
        const val FUTURE_TOLERANCE_MILLIS = 30_000L
    }
}
