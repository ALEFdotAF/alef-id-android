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
    ): HttpResult = withContext(Dispatchers.IO) {
        coroutineContext.ensureActive()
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
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val responseBody = stream?.use(::readBounded).orEmpty()
            coroutineContext.ensureActive()
            HttpResult(status, responseBody)
        } finally {
            connection.disconnect()
        }
    }

    private fun readBounded(input: InputStream): String {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (output.size() + count > MAX_RESPONSE_BYTES) {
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

    private companion object {
        const val MAX_RESPONSE_BYTES = 1_048_576
    }
}
