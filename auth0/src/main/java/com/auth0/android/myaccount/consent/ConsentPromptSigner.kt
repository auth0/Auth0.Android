package com.auth0.android.myaccount.consent

import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import com.auth0.android.authentication.storage.BiometricAuthenticator
import com.auth0.android.authentication.storage.BiometricAvailability
import com.auth0.android.authentication.storage.BiometricResult
import com.auth0.android.callback.Callback
import com.auth0.android.request.internal.CommonThreadSwitcher
import com.auth0.android.request.internal.ThreadSwitcher
import java.security.Signature
import java.security.SignatureException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Signs with a user-authentication-bound key through `BiometricPrompt.CryptoObject`, so the
 * Keystore only allows the signature after the user authenticates. Unlike
 * `SecureCredentialsManager`'s session-based `BiometricPolicy`, every signature needs a prompt.
 * The checks and the prompt itself come from the shared [BiometricAuthenticator].
 */
internal class ConsentPromptSigner(
    private val authenticatorFactory: (FragmentActivity) -> BiometricAuthenticator =
        { BiometricAuthenticator(it) },
    private val threadSwitcher: ThreadSwitcher = CommonThreadSwitcher.getInstance()
) {

    /**
     * Authenticates the user, then signs [input] with [signature] and delivers the raw `R || S`
     * signature. Must be called on the main thread; the signature itself is computed on a
     * background thread, so [callback] completes there. Returns a function that cancels the prompt.
     *
     * If [activity] is destroyed while the prompt is showing (a rotation, for example), AndroidX
     * drops the prompt's callback, so the prompt is dismissed and [callback] fails with
     * [ConsentSigningException.NO_ACTIVITY] instead of never completing.
     */
    fun sign(
        activity: FragmentActivity,
        protection: ConsentSigningProtection,
        options: ConsentPromptOptions,
        signature: Signature,
        input: ByteArray,
        callback: Callback<ByteArray, ConsentSigningException>
    ): () -> Unit {
        val authenticators = if (protection == ConsentSigningProtection.DEVICE_CREDENTIAL) {
            Authenticators.DEVICE_CREDENTIAL
        } else {
            Authenticators.BIOMETRIC_STRONG
        }
        val authenticator = authenticatorFactory(activity)
        val availability = authenticator.checkAvailability(authenticators)
        if (availability is BiometricAvailability.Unavailable) {
            callback.onFailure(mapUnavailable(availability))
            return {}
        }

        val promptInfo = BiometricAuthenticator.promptInfo(
            options.title,
            options.subtitle,
            options.description,
            options.negativeButtonText,
            authenticators
        )
        // Exactly one outcome: the prompt's result, or the activity being destroyed first.
        val finished = AtomicBoolean(false)
        val destroyObserver = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_DESTROY && finished.compareAndSet(false, true)) {
                authenticator.cancel()
                callback.onFailure(ConsentSigningException.NO_ACTIVITY)
            }
        }
        val started = authenticator.authenticateExclusive(promptInfo, BiometricPrompt.CryptoObject(signature)) { result ->
            if (!finished.compareAndSet(false, true)) return@authenticateExclusive
            activity.lifecycle.removeObserver(destroyObserver)
            when (result) {
                is BiometricResult.Success -> {
                    val authorized = result.cryptoObject?.signature ?: signature
                    threadSwitcher.backgroundThread { signAuthorized(authorized, input, callback) }
                }

                is BiometricResult.Error -> callback.onFailure(mapError(result.errorCode))
            }
        }
        if (!started) {
            // Another prompt is open on this activity: showing a second one would let AndroidX
            // deliver the user's authentication to the wrong request.
            callback.onFailure(ConsentSigningException.PROMPT_IN_PROGRESS)
            return {}
        }
        if (!finished.get()) {
            activity.lifecycle.addObserver(destroyObserver)
        }
        return { authenticator.cancel() }
    }

    private fun signAuthorized(
        authorized: Signature,
        input: ByteArray,
        callback: Callback<ByteArray, ConsentSigningException>
    ) {
        val rawSignature = try {
            authorized.update(input)
            ConsentJws.derToRaw(authorized.sign())
        } catch (e: SignatureException) {
            callback.onFailure(ConsentSigningException(ConsentSigningException.Code.SIGNING_FAILED, e))
            return
        } catch (e: ConsentSigningException) {
            callback.onFailure(e)
            return
        }
        callback.onSuccess(rawSignature)
    }

    internal companion object {
        internal fun mapUnavailable(availability: BiometricAvailability.Unavailable): ConsentSigningException =
            when (availability.reason) {
                BiometricAvailability.Reason.DEVICE_CREDENTIAL_NEEDS_API_30 ->
                    ConsentSigningException.PROTECTION_UNSUPPORTED

                else -> ConsentSigningException.BIOMETRIC_UNAVAILABLE
            }

        internal fun mapError(errorCode: Int): ConsentSigningException = when (errorCode) {
            BiometricPrompt.ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
            BiometricPrompt.ERROR_CANCELED -> ConsentSigningException.USER_CANCELLED

            BiometricPrompt.ERROR_LOCKOUT,
            BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> ConsentSigningException.LOCKED_OUT

            BiometricPrompt.ERROR_HW_UNAVAILABLE,
            BiometricPrompt.ERROR_HW_NOT_PRESENT,
            BiometricPrompt.ERROR_NO_BIOMETRICS,
            BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL -> ConsentSigningException.BIOMETRIC_UNAVAILABLE

            else -> ConsentSigningException.SIGNING_FAILED
        }
    }
}
