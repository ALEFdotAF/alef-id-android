package com.alef.id.android

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URLEncoder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal data class HttpResult(val status: Int, val body: String)

internal class HttpClient(private val timeoutMillis: Int) {
    suspend fun getJson(uri: android.net.Uri, accessToken: String): HttpResult = request(
        uri = uri,
        method = "GET",
        headers = mapOf("Accept" to "application/json", "Authorization" to "Bearer $accessToken"),
    )

    suspend fun get(uri: android.net.Uri, maxBytes: Int = MAX_RESPONSE_BYTES): HttpResult = request(
        uri = uri,
        method = "GET",
        headers = mapOf("Accept" to "application/json, application/jwk-set+json"),
        maxBytes = maxBytes,
    )

    fun getBlocking(uri: android.net.Uri, maxBytes: Int = MAX_RESPONSE_BYTES): HttpResult = execute(
        uri = uri,
        method = "GET",
        headers = mapOf("Accept" to "application/json, application/jwk-set+json"),
        body = null,
        maxBytes = maxBytes,
    )

    suspend fun postForm(uri: android.net.Uri, parameters: Map<String, String>): HttpResult = request(
        uri = uri,
        method = "POST",
        headers = mapOf(
            "Accept" to "application/json",
            "Content-Type" to "application/x-www-form-urlencoded",
        ),
        body = parameters.entries.joinToString("&") { (key, value) ->
            "${urlEncode(key)}=${urlEncode(value)}"
        }.toByteArray(Charsets.UTF_8),
    )

    private suspend fun request(
        uri: android.net.Uri,
        method: String,
        headers: Map<String, String>,
        body: ByteArray? = null,
        maxBytes: Int = MAX_RESPONSE_BYTES,
    ): HttpResult = withContext(Dispatchers.IO) {
        coroutineContext.ensureActive()
        val result = execute(uri, method, headers, body, maxBytes)
        coroutineContext.ensureActive()
        result
    }

    private fun execute(
        uri: android.net.Uri,
        method: String,
        headers: Map<String, String>,
        body: ByteArray?,
        maxBytes: Int,
    ): HttpResult {
        val connection = URI(uri.toString()).toURL().openConnection() as HttpURLConnection
        try {
            connection.connectTimeout = timeoutMillis
            connection.readTimeout = timeoutMillis
            connection.instanceFollowRedirects = false
            connection.requestMethod = method
            headers.forEach(connection::setRequestProperty)
            if (body != null) {
                connection.doOutput = true
                connection.setFixedLengthStreamingMode(body.size)
                connection.outputStream.use { it.write(body) }
            }
            val status = connection.responseCode
            if (status in 300..399) {
                throw RedirectRejectedException(status)
            }
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val responseBody = stream?.use { readBounded(it, maxBytes) }.orEmpty()
            return HttpResult(status, responseBody)
        } finally {
            connection.disconnect()
        }
    }

    private fun readBounded(input: InputStream, maxBytes: Int): String {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (output.size() + count > maxBytes) {
                throw AlefIdException.InvalidTokenResponse("The identity response exceeded the size limit")
            }
            output.write(buffer, 0, count)
        }
        return output.toString(Charsets.UTF_8.name())
    }

    private fun urlEncode(value: String): String = URLEncoder.encode(value, Charsets.UTF_8.name())

    fun jsonObject(result: HttpResult): JSONObject = try {
        JSONObject(result.body)
    } catch (error: Exception) {
        throw AlefIdException.InvalidTokenResponse(cause = error)
    }

    companion object {
        const val MAX_RESPONSE_BYTES = 1_048_576
        const val MAX_JWKS_BYTES = 262_144
    }
}

internal class RedirectRejectedException(val status: Int) : Exception("HTTP redirects are not followed")
