package com.alef.id.android

import net.openid.appauth.AuthorizationServiceConfiguration
import org.json.JSONArray

internal object DiscoveryValidator {
    fun validate(configuration: AuthorizationServiceConfiguration, config: AlefIdConfig) {
        val discovery = configuration.discoveryDoc ?: throw AlefIdException.Discovery()
        try {
            require(discovery.issuer == config.issuer.toString()) { "Unexpected issuer" }
            val allowLoopback = config.issuer.host in setOf("127.0.0.1", "localhost", "::1")
            requireHttps(configuration.authorizationEndpoint, "authorization_endpoint", allowLoopback)
            requireHttps(configuration.tokenEndpoint, "token_endpoint", allowLoopback)
            requireHttps(discovery.jwksUri, "jwks_uri", allowLoopback)
            if (!allowLoopback) {
                require(discovery.jwksUri.scheme == config.issuer.scheme) {
                    "jwks_uri must use the issuer scheme"
                }
                require(discovery.jwksUri.host.equals(config.issuer.host, ignoreCase = true)) {
                    "jwks_uri must use the issuer host"
                }
            }
            val userInfo = discovery.userinfoEndpoint ?: error("Missing UserInfo endpoint")
            requireHttps(userInfo, "userinfo_endpoint", allowLoopback)
            discovery.endSessionEndpoint?.let { requireHttps(it, "end_session_endpoint", allowLoopback) }
            discovery.docJson.optString("revocation_endpoint").takeIf(String::isNotBlank)?.let {
                requireHttps(android.net.Uri.parse(it), "revocation_endpoint", allowLoopback)
            }
            require("code" in discovery.responseTypesSupported) { "Authorization Code is unsupported" }
            require("S256" in discovery.docJson.stringArray("code_challenge_methods_supported")) {
                "S256 PKCE is unsupported"
            }
            require("none" in discovery.tokenEndpointAuthMethodsSupported) {
                "Public-client token authentication is unsupported"
            }
            require("RS256" in discovery.idTokenSigningAlgorithmValuesSupported) {
                "RS256 ID tokens are unsupported"
            }
        } catch (error: AlefIdException) {
            throw error
        } catch (error: Exception) {
            throw AlefIdException.Discovery(error)
        }
    }
}

private fun org.json.JSONObject.stringArray(name: String): List<String> {
    val array: JSONArray = optJSONArray(name) ?: return emptyList()
    return List(array.length()) { index -> array.optString(index) }
}
