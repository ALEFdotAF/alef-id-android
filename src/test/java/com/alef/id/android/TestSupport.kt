package com.alef.id.android

import android.content.Intent
import android.net.Uri
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import java.util.Date
import net.openid.appauth.AuthorizationRequest
import net.openid.appauth.AuthorizationResponse
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.json.JSONArray
import org.json.JSONObject

internal class FakeSecureValueStore : SecureValueStore {
    private val values = linkedMapOf<String, String>()
    override fun read(key: String): String? = values[key]
    override fun write(key: String, value: String) { values[key] = value }
    override fun clear(key: String) { values.remove(key) }
    fun snapshot(): Map<String, String> = values.toMap()
}

internal object TestTokens {
    val signingKey: RSAKey = RSAKeyGenerator(2048).keyID("alef-test-key").generate()

    fun idToken(
        issuer: String,
        clientId: String,
        subject: String = "user-123",
        nonce: String,
        key: RSAKey = signingKey,
        nowSeconds: Long = System.currentTimeMillis() / 1_000,
        subjectClaim: Any? = subject,
        includeSubject: Boolean = true,
    ): String {
        val builder = JWTClaimsSet.Builder()
            .issuer(issuer)
            .audience(clientId)
            .issueTime(Date(nowSeconds * 1_000))
            .expirationTime(Date((nowSeconds + 300) * 1_000))
            .claim("nonce", nonce)
        if (includeSubject) {
            if (subjectClaim is String) builder.subject(subjectClaim) else builder.claim("sub", subjectClaim)
        }
        val claims = builder.build()
        val jwt = SignedJWT(
            JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.keyID).build(),
            claims,
        )
        jwt.sign(RSASSASigner(key))
        return jwt.serialize()
    }
}

internal fun testClaims(idToken: String): AlefIdTokenClaims {
    val claims = SignedJWT.parse(idToken).jwtClaimsSet
    return AlefIdTokenClaims(
        issuer = claims.issuer,
        subject = claims.subject,
        audience = claims.audience,
        expiresAtEpochSeconds = claims.expirationTime.time / 1_000,
        issuedAtEpochSeconds = claims.issueTime.time / 1_000,
        nonce = claims.getStringClaim("nonce"),
        claims = claims.claims,
    )
}

internal fun MockWebServer.discoveryJson(
    includeRevocation: Boolean = true,
    jwksUri: String? = null,
    authorizationResponseIssParameterSupported: Boolean = false,
): JSONObject {
    val issuer = url("/").toString()
    val json = JSONObject()
        .put("issuer", issuer)
        .put("authorization_endpoint", "${issuer}authorize")
        .put("token_endpoint", "${issuer}token")
        .put("userinfo_endpoint", "${issuer}userinfo")
        .put("jwks_uri", jwksUri ?: "${issuer}jwks")
        .put("end_session_endpoint", "${issuer}logout")
        .put("response_types_supported", JSONArray(listOf("code")))
        .put("subject_types_supported", JSONArray(listOf("public")))
        .put("id_token_signing_alg_values_supported", JSONArray(listOf("RS256")))
        .put("token_endpoint_auth_methods_supported", JSONArray(listOf("none")))
        .put("code_challenge_methods_supported", JSONArray(listOf("S256")))
    if (includeRevocation) json.put("revocation_endpoint", "${issuer}revoke")
    if (authorizationResponseIssParameterSupported) {
        json.put("authorization_response_iss_parameter_supported", true)
    }
    return json
}

internal fun MockWebServer.enqueueDiscovery(
    includeRevocation: Boolean = true,
    jwksUri: String? = null,
    authorizationResponseIssParameterSupported: Boolean = false,
) {
    enqueue(
        MockResponse().setResponseCode(200).setHeader("Content-Type", "application/json")
            .setBody(discoveryJson(includeRevocation, jwksUri, authorizationResponseIssParameterSupported).toString()),
    )
}

internal fun MockWebServer.enqueueJwks() {
    enqueue(MockResponse().setResponseCode(200).setHeader("Content-Type", "application/json").setBody(jwksJson()))
}

internal fun jwksJson(): String = JSONObject()
    .put("keys", JSONArray().put(JSONObject(TestTokens.signingKey.toPublicJWK().toJSONObject())))
    .toString()

internal fun tokenJson(
    issuer: String,
    clientId: String,
    nonce: String,
    accessToken: String = "access-1",
    refreshToken: String? = "refresh-1",
    includeIdToken: Boolean = true,
    subject: String = "user-123",
    idToken: String? = null,
): String {
    val json = JSONObject()
        .put("access_token", accessToken)
        .put("token_type", "Bearer")
        .put("expires_in", 3600)
        .put("scope", "openid profile email offline_access")
    if (refreshToken != null) json.put("refresh_token", refreshToken)
    if (includeIdToken) {
        json.put("id_token", idToken ?: TestTokens.idToken(issuer, clientId, subject = subject, nonce = nonce))
    }
    return json.toString()
}

internal fun MockWebServer.enqueueToken(
    issuer: String,
    clientId: String,
    nonce: String,
    accessToken: String = "access-1",
    refreshToken: String? = "refresh-1",
    includeIdToken: Boolean = true,
) {
    val json = JSONObject()
        .put("access_token", accessToken)
        .put("token_type", "Bearer")
        .put("expires_in", 3600)
        .put("scope", "openid profile email offline_access")
    if (refreshToken != null) json.put("refresh_token", refreshToken)
    if (includeIdToken) json.put("id_token", TestTokens.idToken(issuer, clientId, nonce = nonce))
    enqueue(MockResponse().setResponseCode(200).setHeader("Content-Type", "application/json").setBody(json.toString()))
}

internal fun callbackIntent(
    request: AuthorizationRequest,
    callback: Uri,
    code: String = "authorization-code",
    state: String? = request.state,
    iss: String? = null,
    duplicateIss: Boolean = false,
): Intent {
    val response = AuthorizationResponse.Builder(request)
        .setAuthorizationCode(code)
        .setState(state)
        .build()
    val builder = callback.buildUpon()
        .appendQueryParameter("code", code)
        .appendQueryParameter("state", state)
    if (iss != null) builder.appendQueryParameter("iss", iss)
    if (duplicateIss) {
        builder.appendQueryParameter("iss", iss ?: "https://id.api.alef.af")
        builder.appendQueryParameter("iss", "https://attacker.example")
    }
    return response.toIntent().setData(builder.build())
}

internal fun newTestClient(server: MockWebServer, store: FakeSecureValueStore): AlefIdClient =
    AlefIdClient(
        context = org.robolectric.RuntimeEnvironment.getApplication(),
        config = AlefIdConfig(
            issuer = Uri.parse(server.url("/").toString()),
            clientId = "android-public-client",
            redirectUri = Uri.parse("alefid://com.alef.example/oauth/callback"),
            scopes = linkedSetOf(
                AlefScope.OPENID,
                AlefScope.PROFILE,
                AlefScope.EMAIL,
                AlefScope.OFFLINE_ACCESS,
            ),
        ),
        secureStore = store,
        idTokenValidator = IdTokenValidator { idToken, _, _, expectedNonce ->
            val claims = testClaims(idToken)
            if (claims.nonce != expectedNonce || claims.subject.isNullOrBlank()) {
                throw AlefIdException.InvalidIdToken()
            }
            claims
        },
    )

internal fun newTestClientWithRealValidator(server: MockWebServer, store: FakeSecureValueStore): AlefIdClient =
    AlefIdClient(
        context = org.robolectric.RuntimeEnvironment.getApplication(),
        config = AlefIdConfig(
            issuer = Uri.parse(server.url("/").toString()),
            clientId = "android-public-client",
            redirectUri = Uri.parse("alefid://com.alef.example/oauth/callback"),
            scopes = linkedSetOf(
                AlefScope.OPENID,
                AlefScope.PROFILE,
                AlefScope.EMAIL,
                AlefScope.OFFLINE_ACCESS,
            ),
        ),
        secureStore = store,
        idTokenValidator = NimbusIdTokenValidator(),
    )
