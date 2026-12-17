package com.auth0.android.myaccount.consent

import com.auth0.android.Auth0
import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.auth0.android.callback.Callback
import org.hamcrest.MatcherAssert.assertThat
import org.hamcrest.Matchers
import org.junit.After
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import java.security.Signature

@RunWith(RobolectricTestRunner::class)
public class ConsentSignatureSourceTest {

    private lateinit var context: Context
    private lateinit var keyStore: FakeConsentKeyStore
    private lateinit var activity: FragmentActivity
    private lateinit var promptSigner: ConsentPromptSigner
    private val originalKeyStore = ConsentSigningKey.defaultKeyStore
    private val token = ConsentFixtures.accessToken("auth0|123")

    private class Result : Callback<ByteArray, ConsentSigningException> {
        var signature: ByteArray? = null
        var error: ConsentSigningException? = null
        override fun onSuccess(result: ByteArray) {
            signature = result
        }

        override fun onFailure(error: ConsentSigningException) {
            this.error = error
        }
    }

    @Before
    public fun setUp() {
        context = RuntimeEnvironment.getApplication()
        Auth0.getInstance(context, "CLIENT_ID", "samples.auth0.com")
        keyStore = FakeConsentKeyStore()
        ConsentSigningKey.defaultKeyStore = keyStore
        activity = ConsentFixtures.activity()
        promptSigner = mock()
    }

    @After
    public fun tearDown() {
        ConsentSigningKey.defaultKeyStore = originalKeyStore
        Auth0.resetForTesting()
        context.getSharedPreferences(ConsentKeyRegistry.PREFERENCES_NAME, Context.MODE_PRIVATE)
            .edit().clear().commit()
    }

    private fun key(protection: ConsentSigningProtection, kid: String? = "csk_1", sub: String? = "auth0|123"): ConsentSigningKey {
        val key = ConsentSigningKey.generate("k", protection)
        kid?.let { key.saveRegistration(it, sub) }
        return key
    }

    private fun source(key: ConsentSigningKey, accessToken: String = token) =
        KeySignatureSource(key, accessToken, activity, ConsentPromptOptions(), promptSigner)

    @Test
    public fun `prepare returns the kid of a registered key`() {
        assertThat(source(key(ConsentSigningProtection.NONE)).prepare(), Matchers.`is`("csk_1"))
    }

    @Test
    public fun `prepare fails for a key that isn't registered`() {
        val error = assertThrows(ConsentSigningException::class.java) {
            source(key(ConsentSigningProtection.NONE, kid = null)).prepare()
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.KEY_NOT_REGISTERED))
    }

    @Test
    public fun `prepare fails for a key registered to another user`() {
        val error = assertThrows(ConsentSigningException::class.java) {
            source(key(ConsentSigningProtection.NONE), ConsentFixtures.accessToken("auth0|other")).prepare()
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.KEY_BELONGS_TO_ANOTHER_USER))
    }

    @Test
    public fun `prepare skips the user check when the token can't be decoded`() {
        assertThat(source(key(ConsentSigningProtection.NONE), "opaque-token").prepare(), Matchers.`is`("csk_1"))
    }

    @Test
    public fun `prepare fails when the activity for the prompt was destroyed`() {
        whenever(activity.isDestroyed).thenReturn(true)

        val error = assertThrows(ConsentSigningException::class.java) {
            source(key(ConsentSigningProtection.BIOMETRIC)).prepare()
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.NO_ACTIVITY))
    }

    @Test
    public fun `unprotected keys sign without a prompt`() {
        val result = Result()
        val source = source(key(ConsentSigningProtection.NONE))

        source.sign(INPUT, result)

        assertThat(source.requiresPrompt, Matchers.`is`(false))
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format").apply {
            initVerify(keyStore.keys.values.single().public)
            update(INPUT)
        }
        assertThat(verifier.verify(result.signature), Matchers.`is`(true))
        verify(promptSigner, never()).sign(any(), any(), any(), any(), any(), any())
    }

    @Test
    public fun `protected keys sign through the prompt and can be cancelled`() {
        var cancelled = false
        whenever(promptSigner.sign(eq(activity), eq(ConsentSigningProtection.BIOMETRIC), any(), any(), eq(INPUT), any()))
            .thenReturn { cancelled = true }
        val source = source(key(ConsentSigningProtection.BIOMETRIC))

        source.sign(INPUT, Result())
        source.cancel()

        assertThat(source.requiresPrompt, Matchers.`is`(true))
        assertThat(cancelled, Matchers.`is`(true))
    }

    @Test
    public fun `an activity in the background fails with NO_ACTIVITY instead of a prompt that never shows`() {
        val key = key(ConsentSigningProtection.BIOMETRIC)
        listOf(
            ConsentFixtures.activity(state = androidx.lifecycle.Lifecycle.State.CREATED),
            ConsentFixtures.activity(stateSaved = true)
        ).forEach { background ->
            val source = KeySignatureSource(key, token, background, ConsentPromptOptions(), promptSigner)

            assertThat(
                assertThrows(ConsentSigningException::class.java) { source.prepare() },
                Matchers.`is`(ConsentSigningException.NO_ACTIVITY)
            )
            val result = Result()
            source.sign(INPUT, result)
            assertThat(result.error, Matchers.`is`(ConsentSigningException.NO_ACTIVITY))
        }
        verify(promptSigner, never()).sign(any(), any(), any(), any(), any(), any())
    }

    @Test
    public fun `the prompt's cancel handle is released once the prompt has a result`() {
        var cancelCalls = 0
        val delivered = argumentCaptor<Callback<ByteArray, ConsentSigningException>>()
        whenever(promptSigner.sign(eq(activity), any(), any(), any(), eq(INPUT), delivered.capture()))
            .thenReturn { cancelCalls++ }
        val source = source(key(ConsentSigningProtection.BIOMETRIC))
        val result = Result()

        source.sign(INPUT, result)
        delivered.firstValue.onSuccess(ByteArray(64))
        source.cancel()

        assertThat(result.signature!!.size, Matchers.`is`(64))
        assertThat(cancelCalls, Matchers.`is`(0))
    }

    @Test
    public fun `sign fails when the activity is gone`() {
        val source = source(key(ConsentSigningProtection.BIOMETRIC))
        whenever(activity.isDestroyed).thenReturn(true)
        val result = Result()

        source.sign(INPUT, result)

        assertThat(result.error, Matchers.`is`(ConsentSigningException.NO_ACTIVITY))
    }

    @Test
    public fun `sign fails when the key was removed`() {
        val source = source(key(ConsentSigningProtection.NONE))
        keyStore.keys.clear()
        val result = Result()

        source.sign(INPUT, result)

        assertThat(result.error, Matchers.`is`(ConsentSigningException.KEY_NOT_FOUND))
    }

    @Test
    public fun `app signers provide the kid and the signature`() {
        val signer = object : ConsentSigner {
            override val kid: String = "csk_app"
            override fun sign(signingInput: ByteArray, callback: Callback<ByteArray, ConsentSigningException>) {
                callback.onSuccess(ByteArray(64))
            }
        }
        val source = AppSignatureSource(signer)
        val result = Result()

        source.sign(INPUT, result)

        assertThat(source.prepare(), Matchers.`is`("csk_app"))
        assertThat(source.requiresPrompt, Matchers.`is`(false))
        assertThat(result.signature!!.size, Matchers.`is`(64))
    }

    @Test
    public fun `accessTokenSubject reads sub or returns null`() {
        assertThat(accessTokenSubject(token), Matchers.`is`("auth0|123"))
        assertThat(accessTokenSubject("opaque"), Matchers.nullValue())
        assertThat(accessTokenSubject("a.!!!.c"), Matchers.nullValue())
        assertThat(accessTokenSubject("e30.bm90LWpzb24.c"), Matchers.nullValue())
    }

    private companion object {
        private val INPUT = "header.payload".toByteArray()
    }
}
