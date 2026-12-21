package com.alef.example

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.lifecycleScope
import com.alef.id.android.AlefIdClient
import com.alef.id.android.AlefIdConfig
import com.alef.id.android.AlefIdException
import com.alef.id.android.AlefLoginOptions
import com.alef.id.android.AlefScope
import kotlinx.coroutines.launch

class LoginActivity : ComponentActivity() {
    private lateinit var alefId: AlefIdClient

    private val authorization = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        lifecycleScope.launch {
            try {
                val callback = alefId.handleAuthorizationResult(result.resultCode, result.data)
                when (callback.returnTo) {
                    null, "dashboard" -> showSignedIn(callback.tokens.accessToken)
                    else -> showError("Unknown return destination")
                }
            } catch (error: AlefIdException.AuthorizationCancelled) {
                showSignedOut()
            } catch (error: AlefIdException) {
                showError(error.code.name)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        alefId = AlefIdClient(
            this,
            AlefIdConfig(
                issuer = Uri.parse("https://id.api.alef.af"),
                clientId = "your-public-android-client",
                redirectUri = Uri.parse("https://alef.af/oauth/callback"),
                scopes = linkedSetOf(
                    AlefScope.OPENID,
                    AlefScope.PROFILE,
                    AlefScope.EMAIL,
                    AlefScope.OFFLINE_ACCESS,
                ),
            ),
        )
    }

    fun startLogin() {
        lifecycleScope.launch {
            try {
                authorization.launch(alefId.createAuthorizationIntent(AlefLoginOptions(returnTo = "dashboard")))
            } catch (error: AlefIdException) {
                showError(error.code.name)
            }
        }
    }

    override fun onDestroy() {
        alefId.close()
        super.onDestroy()
    }

    private fun showSignedIn(accessToken: String) {
        // Use the token only for the intended API call. Never log it.
    }

    private fun showSignedOut() = Unit
    private fun showError(safeCode: String) = Unit
}
