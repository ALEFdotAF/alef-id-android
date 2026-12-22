package com.alef.id.android

import android.net.Uri
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class CallbackUriValidatorTest {
    private val expected = Uri.parse("https://app.example.com/oauth/callback?tenant=one")

    @Test
    fun `accepts exact registered redirect with OAuth response parameters`() {
        CallbackUriValidator.validate(
            Uri.parse("https://app.example.com/oauth/callback?tenant=one&code=code&state=state"),
            expected,
        )
    }

    @Test
    fun `rejects host path fixed-query and fragment substitution`() {
        for (actual in listOf(
            "https://attacker.example/oauth/callback?tenant=one&code=c&state=s",
            "https://app.example.com/other?tenant=one&code=c&state=s",
            "https://app.example.com/oauth/callback?tenant=two&code=c&state=s",
            "https://app.example.com/oauth/callback?tenant=one&code=c&state=s#other",
        )) {
            assertThrows(AlefIdException.InvalidCallback::class.java) {
                CallbackUriValidator.validate(Uri.parse(actual), expected)
            }
        }
    }

    @Test
    fun `rejects duplicate singleton OAuth parameters`() {
        assertThrows(AlefIdException.InvalidCallback::class.java) {
            CallbackUriValidator.validate(
                Uri.parse("https://app.example.com/oauth/callback?tenant=one&code=c&state=one&state=two"),
                expected,
            )
        }
        assertThrows(AlefIdException.InvalidCallback::class.java) {
            CallbackUriValidator.validate(
                Uri.parse("https://app.example.com/oauth/callback?tenant=one&code=c&state=s&iss=https://id.example&iss=https://other.example"),
                expected,
            )
        }
    }
}
