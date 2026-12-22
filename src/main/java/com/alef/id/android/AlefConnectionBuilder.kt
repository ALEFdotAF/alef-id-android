package com.alef.id.android

import android.net.Uri
import java.net.HttpURLConnection
import java.net.URI
import net.openid.appauth.connectivity.ConnectionBuilder

internal class AlefConnectionBuilder(
    private val timeoutMillis: Int,
) : ConnectionBuilder {
    override fun openConnection(uri: Uri): HttpURLConnection {
        val loopback = uri.host in LOOPBACK_HOSTS
        require(uri.scheme == "https" || (uri.scheme == "http" && loopback)) {
            "only https connections are permitted except on loopback"
        }
        val connection = URI(uri.toString()).toURL().openConnection() as HttpURLConnection
        connection.connectTimeout = timeoutMillis
        connection.readTimeout = timeoutMillis
        connection.instanceFollowRedirects = false
        return connection
    }

    private companion object {
        val LOOPBACK_HOSTS = setOf("127.0.0.1", "localhost", "::1")
    }
}
