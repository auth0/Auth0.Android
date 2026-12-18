package com.auth0.android.myaccount.consent

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleObserver
import com.auth0.android.authentication.storage.BiometricAuthenticator
import com.auth0.android.callback.Callback
import org.hamcrest.MatcherAssert.assertThat
import org.hamcrest.Matchers
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Rule
import com.auth0.android.util.CommonThreadSwitcherRule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.verify
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.KeyPair
import java.security.Signature

@RunWith(RobolectricTestRunner::class)
public class ConsentPromptSignerTest {

    @get:Rule
    public val threadSwitcherRule: CommonThreadSwitcherRule = CommonThreadSwitcherRule()


    private lateinit var activity: FragmentActivity
    private lateinit var lifecycle: Lifecycle
    private lateinit var biometricManager: BiometricManager
    private lateinit var keyPair: KeyPair
    private lateinit var signature: Signature
    private lateinit var prompt: BiometricPrompt
    private var promptCallback: BiometricPrompt.AuthenticationCallback? = null
    private val result = Result()

    private class Launch(
        val promptInfo: BiometricPrompt.PromptInfo,
        val cryptoObject: BiometricPrompt.CryptoObject,
        val callback: BiometricPrompt.AuthenticationCallback
    )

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

    private val signer by lazy {
        ConsentPromptSigner(authenticatorFactory = { host ->
            BiometricAuthenticator(host, biometricManager) { _, callback ->
                promptCallback = callback
                prompt
            }
        })
    }

    /** The prompt that was shown, or `null` if none was. */
    private val launched: Launch?
        get() {
            val callback = promptCallback ?: return null
            val info = argumentCaptor<BiometricPrompt.PromptInfo>()
            val crypto = argumentCaptor<BiometricPrompt.CryptoObject>()
            verify(prompt).authenticate(info.capture(), crypto.capture())
            return Launch(info.firstValue, crypto.firstValue, callback)
        }

    @Before
    public fun setUp() {
        activity = mock()
        lifecycle = mock()
        whenever(activity.lifecycle).thenReturn(lifecycle)
        biometricManager = mock()
        prompt = mock()
        whenever(biometricManager.canAuthenticate(any())).thenReturn(BiometricManager.BIOMETRIC_SUCCESS)
        keyPair = FakeConsentKeyStore.newKeyPair()
        signature = Signature.getInstance("SHA256withECDSA").apply { initSign(keyPair.private) }
    }

    private fun sign(protection: ConsentSigningProtection, options: ConsentPromptOptions = ConsentPromptOptions()): () -> Unit =
        signer.sign(activity, protection, options, signature, INPUT, result)

    @Test
    public fun `biometric keys prompt for strong biometrics with a negative button`() {
        sign(ConsentSigningProtection.BIOMETRIC, ConsentPromptOptions("Approve", "Sub", "Desc", "No"))

        val info = launched!!.promptInfo
        assertThat(info.allowedAuthenticators, Matchers.`is`(Authenticators.BIOMETRIC_STRONG))
        assertThat(info.title.toString(), Matchers.`is`("Approve"))
        assertThat(info.subtitle.toString(), Matchers.`is`("Sub"))
        assertThat(info.description.toString(), Matchers.`is`("Desc"))
        assertThat(info.negativeButtonText.toString(), Matchers.`is`("No"))
        assertThat(launched!!.cryptoObject.signature, Matchers.sameInstance(signature))
    }

    @Test
    @Config(sdk = [30])
    public fun `device credential keys prompt for the device credential without a negative button`() {
        sign(ConsentSigningProtection.DEVICE_CREDENTIAL)

        val info = launched!!.promptInfo
        assertThat(info.allowedAuthenticators, Matchers.`is`(Authenticators.DEVICE_CREDENTIAL))
        assertThat(info.title.toString(), Matchers.`is`("Confirm your approval"))
        assertThat(info.negativeButtonText.toString(), Matchers.`is`(""))
    }

    @Test
    public fun `success signs the input with the authorized signature`() {
        sign(ConsentSigningProtection.BIOMETRIC)
        val prompt = launched!!
        val authResult = mock<BiometricPrompt.AuthenticationResult>()
        whenever(authResult.cryptoObject).thenReturn(prompt.cryptoObject)

        prompt.callback.onAuthenticationSucceeded(authResult)

        assertThat(result.error, Matchers.nullValue())
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format").apply {
            initVerify(keyPair.public)
            update(INPUT)
        }
        assertThat(verifier.verify(result.signature), Matchers.`is`(true))
    }

    @Test
    public fun `after the user authenticates, the signature is computed on a background thread`() {
        val background = mutableListOf<Runnable>()
        val switcher = object : com.auth0.android.request.internal.ThreadSwitcher {
            override fun mainThread(runnable: Runnable) = runnable.run()
            override fun backgroundThread(runnable: Runnable) {
                background.add(runnable)
            }
        }
        val offMain = ConsentPromptSigner(authenticatorFactory = { host ->
            BiometricAuthenticator(host, biometricManager) { _, callback ->
                promptCallback = callback
                prompt
            }
        }, threadSwitcher = switcher)
        offMain.sign(activity, ConsentSigningProtection.BIOMETRIC, ConsentPromptOptions(), signature, INPUT, result)
        val prompt = launched!!
        val authResult = mock<BiometricPrompt.AuthenticationResult>()
        whenever(authResult.cryptoObject).thenReturn(prompt.cryptoObject)

        prompt.callback.onAuthenticationSucceeded(authResult)
        assertThat(result.signature, Matchers.nullValue()) // nothing signed on the prompt's thread

        background.single().run()
        assertThat(result.signature!!.size, Matchers.`is`(64))
    }

    @Test
    public fun `success fails with SIGNING_FAILED when the signature can't be produced`() {
        sign(ConsentSigningProtection.BIOMETRIC)
        val authResult = mock<BiometricPrompt.AuthenticationResult>()
        // A Signature that was never initialised throws SignatureException.
        whenever(authResult.cryptoObject).thenReturn(
            BiometricPrompt.CryptoObject(Signature.getInstance("SHA256withECDSA"))
        )

        launched!!.callback.onAuthenticationSucceeded(authResult)

        assertThat(result.error, Matchers.`is`(ConsentSigningException.SIGNING_FAILED))
    }

    @Test
    public fun `fails with BIOMETRIC_UNAVAILABLE without showing a prompt`() {
        whenever(biometricManager.canAuthenticate(any())).thenReturn(BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED)

        sign(ConsentSigningProtection.BIOMETRIC)

        assertThat(launched, Matchers.nullValue())
        assertThat(result.error, Matchers.`is`(ConsentSigningException.BIOMETRIC_UNAVAILABLE))
    }

    @Test
    public fun `prompt errors are mapped`() {
        sign(ConsentSigningProtection.BIOMETRIC)
        launched!!.callback.onAuthenticationError(BiometricPrompt.ERROR_USER_CANCELED, "")
        assertThat(result.error, Matchers.`is`(ConsentSigningException.USER_CANCELLED))

        val expected = mapOf(
            BiometricPrompt.ERROR_NEGATIVE_BUTTON to ConsentSigningException.USER_CANCELLED,
            BiometricPrompt.ERROR_CANCELED to ConsentSigningException.USER_CANCELLED,
            BiometricPrompt.ERROR_LOCKOUT to ConsentSigningException.LOCKED_OUT,
            BiometricPrompt.ERROR_LOCKOUT_PERMANENT to ConsentSigningException.LOCKED_OUT,
            BiometricPrompt.ERROR_NO_BIOMETRICS to ConsentSigningException.BIOMETRIC_UNAVAILABLE,
            BiometricPrompt.ERROR_HW_NOT_PRESENT to ConsentSigningException.BIOMETRIC_UNAVAILABLE,
            BiometricPrompt.ERROR_HW_UNAVAILABLE to ConsentSigningException.BIOMETRIC_UNAVAILABLE,
            BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL to ConsentSigningException.BIOMETRIC_UNAVAILABLE,
            BiometricPrompt.ERROR_TIMEOUT to ConsentSigningException.SIGNING_FAILED
        )
        expected.forEach { (code, error) ->
            assertThat(ConsentPromptSigner.mapError(code), Matchers.`is`(error))
        }
    }

    @Test
    public fun `the returned function cancels the prompt`() {
        val cancel = sign(ConsentSigningProtection.BIOMETRIC)

        cancel()

        verify(prompt).cancelAuthentication()
    }

    @Test
    public fun `an unrecognised biometric does not end the flow`() {
        sign(ConsentSigningProtection.BIOMETRIC)

        launched!!.callback.onAuthenticationFailed()

        assertThat(result.error, Matchers.nullValue())
        assertThat(result.signature, Matchers.nullValue())
    }

    @Test
    @Config(sdk = [29])
    public fun `device credential keys fail with PROTECTION_UNSUPPORTED below API 30`() {
        sign(ConsentSigningProtection.DEVICE_CREDENTIAL)

        assertThat(launched, Matchers.nullValue())
        assertThat(result.error, Matchers.`is`(ConsentSigningException.PROTECTION_UNSUPPORTED))
    }

    @Test
    public fun `the binding message is the default description, unless the app set one`() {
        val default = ConsentPromptOptions().withDefaultDescription("ABCD1234")
        assertThat(default.description, Matchers.`is`("ABCD1234"))
        assertThat(default.title, Matchers.`is`(ConsentPromptOptions().title))

        val custom = ConsentPromptOptions(description = "Pay 10 EUR")
        assertThat(custom.withDefaultDescription("ABCD1234").description, Matchers.`is`("Pay 10 EUR"))
        assertThat(ConsentPromptOptions().withDefaultDescription(null).description, Matchers.nullValue())
        assertThat(ConsentPromptOptions().withDefaultDescription(" ").description, Matchers.nullValue())
    }

    @Test
    public fun `a second prompt on the same activity fails with PROMPT_IN_PROGRESS without creating it`() {
        val fragmentManager = mock<androidx.fragment.app.FragmentManager>()
        whenever(fragmentManager.isStateSaved).thenReturn(false)
        val host = mock<FragmentActivity>().also {
            whenever(it.supportFragmentManager).thenReturn(fragmentManager)
            whenever(it.lifecycle).thenReturn(lifecycle)
        }
        var created = 0
        val tracking = ConsentPromptSigner(authenticatorFactory = { h ->
            BiometricAuthenticator(h, biometricManager) { _, callback ->
                created++
                promptCallback = callback
                prompt
            }
        })
        val first = Result()
        tracking.sign(host, ConsentSigningProtection.BIOMETRIC, ConsentPromptOptions(), signature, INPUT, first)
        val second = Result()

        tracking.sign(host, ConsentSigningProtection.BIOMETRIC, ConsentPromptOptions(), signature, INPUT, second)

        assertThat(second.error, Matchers.`is`(ConsentSigningException.PROMPT_IN_PROGRESS))
        assertThat(created, Matchers.`is`(1))
        promptCallback!!.onAuthenticationError(BiometricPrompt.ERROR_USER_CANCELED, "Cancelled")
        assertThat(first.error, Matchers.`is`(ConsentSigningException.USER_CANCELLED)) // the first still gets its result
    }

    @Test
    public fun `the activity being destroyed during the prompt fails with NO_ACTIVITY once`() {
        sign(ConsentSigningProtection.BIOMETRIC)
        val observer = argumentCaptor<LifecycleObserver>()
        verify(lifecycle).addObserver(observer.capture())

        // A rotation destroys the activity; AndroidX drops the prompt's callback.
        (observer.firstValue as LifecycleEventObserver).onStateChanged(activity, Lifecycle.Event.ON_DESTROY)

        assertThat(result.error, Matchers.`is`(ConsentSigningException.NO_ACTIVITY))
        verify(prompt).cancelAuthentication()

        // A late result from the dismissed prompt is ignored.
        result.error = null
        launched!!.callback.onAuthenticationError(BiometricPrompt.ERROR_CANCELED, "Cancelled")
        assertThat(result.error, Matchers.nullValue())
        assertThat(result.signature, Matchers.nullValue())
    }

    @Test
    public fun `other lifecycle events don't end the prompt, and a result stops watching the activity`() {
        sign(ConsentSigningProtection.BIOMETRIC)
        val observer = argumentCaptor<LifecycleObserver>()
        verify(lifecycle).addObserver(observer.capture())

        (observer.firstValue as LifecycleEventObserver).onStateChanged(activity, Lifecycle.Event.ON_PAUSE)
        assertThat(result.error, Matchers.nullValue())

        launched!!.callback.onAuthenticationError(BiometricPrompt.ERROR_USER_CANCELED, "Cancelled")
        assertThat(result.error, Matchers.`is`(ConsentSigningException.USER_CANCELLED))
        verify(lifecycle).removeObserver(observer.firstValue)
    }

    @Test
    public fun `blank prompt text is rejected when the options are created`() {
        assertThrows(IllegalArgumentException::class.java) { ConsentPromptOptions(title = " ") }
        assertThrows(IllegalArgumentException::class.java) { ConsentPromptOptions(negativeButtonText = "") }
    }

    private companion object {
        private val INPUT = "header.payload".toByteArray()
    }
}
