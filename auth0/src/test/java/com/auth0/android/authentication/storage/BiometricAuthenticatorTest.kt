package com.auth0.android.authentication.storage

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import org.hamcrest.MatcherAssert.assertThat
import org.hamcrest.Matchers
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.Signature

@RunWith(RobolectricTestRunner::class)
public class BiometricAuthenticatorTest {

    private lateinit var activity: FragmentActivity
    private lateinit var biometricManager: BiometricManager
    private lateinit var prompt: BiometricPrompt
    private var promptCallback: BiometricPrompt.AuthenticationCallback? = null
    private val results = mutableListOf<BiometricResult>()

    private val authenticator by lazy {
        BiometricAuthenticator(activity, biometricManager) { _, callback ->
            promptCallback = callback
            prompt
        }
    }

    @Before
    public fun setUp() {
        activity = mock()
        biometricManager = mock()
        prompt = mock()
        whenever(biometricManager.canAuthenticate(any())).thenReturn(BiometricManager.BIOMETRIC_SUCCESS)
    }

    private fun promptInfo(authenticators: Int = Authenticators.BIOMETRIC_STRONG) =
        BiometricAuthenticator.promptInfo("Title", "Sub", "Desc", "Cancel", authenticators)

    // checkAvailability

    @Test
    @Config(sdk = [29])
    public fun `device credential alone is unavailable below API 30 without asking BiometricManager`() {
        val availability = authenticator.checkAvailability(Authenticators.DEVICE_CREDENTIAL)

        assertThat(
            availability,
            Matchers.`is`<BiometricAvailability>(
                BiometricAvailability.Unavailable(BiometricAvailability.Reason.DEVICE_CREDENTIAL_NEEDS_API_30, null)
            )
        )
        verify(biometricManager, never()).canAuthenticate(any())
    }

    @Test
    @Config(sdk = [30])
    public fun `device credential alone is checked with BiometricManager on API 30`() {
        val availability = authenticator.checkAvailability(Authenticators.DEVICE_CREDENTIAL)

        assertThat(availability, Matchers.`is`<BiometricAvailability>(BiometricAvailability.Available))
        verify(biometricManager).canAuthenticate(Authenticators.DEVICE_CREDENTIAL)
    }

    @Test
    @Config(sdk = [28, 29])
    public fun `strong biometrics with device credential fallback is unavailable on API 28 and 29`() {
        val availability = authenticator.checkAvailability(
            Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL
        )

        assertThat(
            availability,
            Matchers.`is`<BiometricAvailability>(
                BiometricAvailability.Unavailable(BiometricAvailability.Reason.STRONG_WITH_FALLBACK_UNSUPPORTED, null)
            )
        )
        verify(biometricManager, never()).canAuthenticate(any())
    }

    @Test
    @Config(sdk = [27, 30])
    public fun `strong biometrics with device credential fallback is checked on API 27 and 30`() {
        val authenticators = Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL

        assertThat(
            authenticator.checkAvailability(authenticators),
            Matchers.`is`<BiometricAvailability>(BiometricAvailability.Available)
        )
        verify(biometricManager).canAuthenticate(authenticators)
    }

    @Test
    public fun `canAuthenticate failures are passed through with their code`() {
        whenever(biometricManager.canAuthenticate(any())).thenReturn(BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED)

        assertThat(
            authenticator.checkAvailability(Authenticators.BIOMETRIC_STRONG),
            Matchers.`is`<BiometricAvailability>(
                BiometricAvailability.Unavailable(
                    BiometricAvailability.Reason.NOT_AVAILABLE,
                    BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED
                )
            )
        )
    }

    // authenticate

    @Test
    public fun `authenticate without a CryptoObject shows the plain prompt and reports success`() {
        val info = promptInfo()
        authenticator.authenticate(info, null) { results.add(it) }

        verify(prompt).authenticate(info)
        promptCallback!!.onAuthenticationSucceeded(authResult(null))

        assertThat(results, Matchers.`is`(listOf<BiometricResult>(BiometricResult.Success(null))))
    }

    @Test
    public fun `authenticate with a CryptoObject passes it to the prompt and back`() {
        val info = promptInfo()
        val crypto = BiometricPrompt.CryptoObject(Signature.getInstance("SHA256withECDSA"))
        authenticator.authenticate(info, crypto) { results.add(it) }

        verify(prompt).authenticate(info, crypto)
        promptCallback!!.onAuthenticationSucceeded(authResult(crypto))

        assertThat(results, Matchers.`is`(listOf<BiometricResult>(BiometricResult.Success(crypto))))
    }

    @Test
    public fun `prompt errors are passed through with their code`() {
        authenticator.authenticate(promptInfo(), null) { results.add(it) }

        promptCallback!!.onAuthenticationError(BiometricPrompt.ERROR_LOCKOUT, "Too many attempts")

        assertThat(results, Matchers.`is`(listOf<BiometricResult>(BiometricResult.Error(BiometricPrompt.ERROR_LOCKOUT))))
    }

    @Test
    public fun `an unrecognised biometric does not end the flow`() {
        authenticator.authenticate(promptInfo(), null) { results.add(it) }

        promptCallback!!.onAuthenticationFailed()
        assertThat(results.isEmpty(), Matchers.`is`(true))

        promptCallback!!.onAuthenticationSucceeded(authResult(null))
        assertThat(results, Matchers.`is`(listOf<BiometricResult>(BiometricResult.Success(null))))
    }

    @Test
    public fun `cancel dismisses the prompt that is showing`() {
        authenticator.cancel()
        verify(prompt, never()).cancelAuthentication()

        authenticator.authenticate(promptInfo(), null) { results.add(it) }
        authenticator.cancel()

        verify(prompt).cancelAuthentication()
    }

    @Test
    public fun `the prompt is released after its final result`() {
        authenticator.authenticate(promptInfo(), null) { results.add(it) }
        promptCallback!!.onAuthenticationError(BiometricPrompt.ERROR_USER_CANCELED, "Cancelled")

        authenticator.cancel()

        verify(prompt, never()).cancelAuthentication()
    }

    private fun visibleActivity(): FragmentActivity {
        val fragmentManager = mock<androidx.fragment.app.FragmentManager>()
        whenever(fragmentManager.isStateSaved).thenReturn(false)
        return mock<FragmentActivity>().also { whenever(it.supportFragmentManager).thenReturn(fragmentManager) }
    }

    private fun authenticatorFor(host: FragmentActivity) =
        BiometricAuthenticator(host, biometricManager) { _, callback ->
            promptCallback = callback
            mock()
        }

    @Test
    public fun `an exclusive prompt is refused while another prompt is open on the activity`() {
        val host = visibleActivity()
        authenticatorFor(host).authenticate(promptInfo(), null) { results.add(it) }
        val first = promptCallback!!

        var created = 0
        val second = BiometricAuthenticator(host, biometricManager) { _, _ -> created++; mock() }
        assertThat(second.authenticateExclusive(promptInfo(), null) {}, Matchers.`is`(false))
        assertThat(created, Matchers.`is`(0)) // no prompt was created, so the first keeps its callback

        first.onAuthenticationError(BiometricPrompt.ERROR_USER_CANCELED, "Cancelled")
        assertThat(second.authenticateExclusive(promptInfo(), null) {}, Matchers.`is`(true))
        promptCallback!!.onAuthenticationError(BiometricPrompt.ERROR_USER_CANCELED, "Cancelled")
    }

    @Test
    public fun `non-exclusive prompts keep today's behaviour`() {
        val host = visibleActivity()
        authenticatorFor(host).authenticate(promptInfo(), null) { results.add(it) }
        val first = promptCallback!!

        var created = 0
        BiometricAuthenticator(host, biometricManager) { _, callback -> created++; promptCallback = callback; mock() }
            .authenticate(promptInfo(), null) { results.add(it) }

        assertThat(created, Matchers.`is`(1)) // SecureCredentialsManager callers are never refused
        promptCallback!!.onAuthenticationError(BiometricPrompt.ERROR_USER_CANCELED, "Cancelled")
        first.onAuthenticationError(BiometricPrompt.ERROR_USER_CANCELED, "Cancelled")
    }

    @Test
    public fun `a non-exclusive prompt is refused while an exclusive prompt is open`() {
        val host = visibleActivity()
        assertThat(authenticatorFor(host).authenticateExclusive(promptInfo(), null) { results.add(it) }, Matchers.`is`(true))
        val exclusive = promptCallback!!

        var created = 0
        val other = BiometricAuthenticator(host, biometricManager) { _, callback -> created++; promptCallback = callback; mock() }
        assertThat(other.authenticate(promptInfo(), null) { results.add(it) }, Matchers.`is`(false))
        assertThat(created, Matchers.`is`(0)) // the exclusive prompt keeps its callback

        exclusive.onAuthenticationError(BiometricPrompt.ERROR_USER_CANCELED, "Cancelled")
        assertThat(other.authenticate(promptInfo(), null) { results.add(it) }, Matchers.`is`(true))
        assertThat(created, Matchers.`is`(1))
    }

    @Test
    public fun `prompts on an activity whose state is saved are not tracked`() {
        val fragmentManager = mock<androidx.fragment.app.FragmentManager>()
        whenever(fragmentManager.isStateSaved).thenReturn(true)
        val host = mock<FragmentActivity>().also { whenever(it.supportFragmentManager).thenReturn(fragmentManager) }
        authenticatorFor(host).authenticate(promptInfo(), null) { } // AndroidX shows nothing and never calls back

        assertThat(authenticatorFor(host).authenticateExclusive(promptInfo(), null) {}, Matchers.`is`(true))
    }

    // promptInfo

    @Test
    public fun `promptInfo sets the negative button when the device credential is not allowed`() {
        val info = promptInfo(Authenticators.BIOMETRIC_STRONG)

        assertThat(info.title.toString(), Matchers.`is`("Title"))
        assertThat(info.subtitle.toString(), Matchers.`is`("Sub"))
        assertThat(info.description.toString(), Matchers.`is`("Desc"))
        assertThat(info.negativeButtonText.toString(), Matchers.`is`("Cancel"))
        assertThat(info.allowedAuthenticators, Matchers.`is`(Authenticators.BIOMETRIC_STRONG))
    }

    @Test
    @Config(sdk = [30])
    public fun `promptInfo leaves the negative button to the system when the device credential is allowed`() {
        val info = promptInfo(Authenticators.BIOMETRIC_WEAK or Authenticators.DEVICE_CREDENTIAL)

        assertThat(info.negativeButtonText.toString(), Matchers.`is`(""))
        assertThat(
            info.allowedAuthenticators,
            Matchers.`is`(Authenticators.BIOMETRIC_WEAK or Authenticators.DEVICE_CREDENTIAL)
        )
    }

    private fun authResult(crypto: BiometricPrompt.CryptoObject?): BiometricPrompt.AuthenticationResult {
        val result = mock<BiometricPrompt.AuthenticationResult>()
        whenever(result.cryptoObject).thenReturn(crypto)
        return result
    }
}
