package com.alef.id.android

import org.json.JSONObject

internal data class StoredRefreshCredential(
    val token: String,
    val nonce: String,
    val scopes: Set<String>,
    val subject: String? = null,
    val issuer: String? = null,
)

internal class RefreshCredentialStore(private val store: SecureValueStore) {
    fun read(): StoredRefreshCredential? {
        val serialized = store.read(KEY) ?: return null
        return try {
            val json = JSONObject(serialized)
            val scopeJson = json.getJSONArray("scopes")
            StoredRefreshCredential(
                token = json.getString("token"),
                nonce = json.getString("nonce"),
                scopes = List(scopeJson.length()) { scopeJson.getString(it) }.toSet(),
                subject = json.optStringOrNull("subject"),
                issuer = json.optStringOrNull("issuer"),
            ).takeIf { it.token.isNotEmpty() && it.nonce.isNotEmpty() }
        } catch (_: Exception) {
            store.clear(KEY)
            null
        }
    }

    fun write(credential: StoredRefreshCredential) {
        val json = JSONObject()
            .put("token", credential.token)
            .put("nonce", credential.nonce)
            .put("scopes", org.json.JSONArray(credential.scopes.toList()))
        credential.subject?.takeIf(String::isNotBlank)?.let { json.put("subject", it) }
        credential.issuer?.takeIf(String::isNotBlank)?.let { json.put("issuer", it) }
        store.write(KEY, json.toString())
    }

    fun clear() = store.clear(KEY)

    private companion object {
        const val KEY = "refresh-credential.v1"
    }
}

private fun JSONObject.optStringOrNull(name: String): String? {
    if (!has(name) || isNull(name)) return null
    return optString(name).takeIf(String::isNotBlank)
}
