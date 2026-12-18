package com.auth0.android.authentication.storage

import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import java.util.WeakHashMap
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Shared biometric handling: API-level rules, availability checks and the [BiometricPrompt].
 * Used by [LocalAuthenticationManager] (credentials) and by consent signing, which each map the
 * neutral [BiometricAvailability] and [BiometricResult] values to their own exception types.
 */
internal class BiometricAuthenticator(
    private val activity: FragmentActivity,
    private val biometricManager: BiometricManager = BiometricManager.from(activity),
    private val promptFactory: (FragmentActivity, BiometricPrompt.AuthenticationCallback) -> BiometricPrompt =
        { host, callback -> BiometricPrompt(host, UiThreadExecutor(), callback) }
) {

    private var prompt: BiometricPrompt? = null

    /** Whether the device can authenticate with [authenticators] (`BiometricManager.Authenticators` flags). */
    fun checkAvailability(authenticators: Int): BiometricAvailability {
        // On Android API 29 and below, DEVICE_CREDENTIAL alone is not supported.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R &&
            authenticators == Authenticators.DEVICE_CREDENTIAL
        ) {
            return BiometricAvailability.Unavailable(
                BiometricAvailability.Reason.DEVICE_CREDENTIAL_NEEDS_API_30,
                null
            )
        }

        // On Android API 28 and 29, BIOMETRIC_STRONG with the device credential fallback is not supported.
        if (Build.VERSION.SDK_INT in Build.VERSION_CODES.P..Build.VERSION_CODES.Q &&
            authenticators == (Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL)
        ) {
            return BiometricAvailability.Unavailable(
                BiometricAvailability.Reason.STRONG_WITH_FALLBACK_UNSUPPORTED,
                null
            )
        }

        // canAuthenticate API doesn't work as expected on all the API levels, need to work on this.
        val result = biometricManager.canAuthenticate(authenticators)
        return if (result == BiometricManager.BIOMETRIC_SUCCESS) {
            BiometricAvailability.Available
        } else {
            BiometricAvailability.Unavailable(BiometricAvailability.Reason.NOT_AVAILABLE, result)
        }
    }

    /**
     * Shows the prompt. [callback] receives exactly one final result; an unrecognised biometric
     * isn't one, because the prompt stays open and the user can retry (#1100).
     *
     * Returns `false` without creating a prompt while an exclusive prompt is open on the
     * activity: AndroidX keeps one callback per activity, so this prompt would take over its
     * result. Non-exclusive prompts don't block each other.
     */
    fun authenticate(
        promptInfo: BiometricPrompt.PromptInfo,
        cryptoObject: BiometricPrompt.CryptoObject?,
        callback: BiometricResultCallback
    ): Boolean = start(promptInfo, cryptoObject, callback, exclusive = false)

    /**
     * Like [authenticate], but only if no prompt from this class is open on the activity. Returns
     * `false` without creating a prompt otherwise: AndroidX keeps one callback per activity, so a
     * second prompt would take over the first one's result.
     */
    fun authenticateExclusive(
        promptInfo: BiometricPrompt.PromptInfo,
        cryptoObject: BiometricPrompt.CryptoObject?,
        onResult: (BiometricResult) -> Unit
    ): Boolean = start(promptInfo, cryptoObject, object : BiometricResultCallback() {
        override fun onResult(result: BiometricResult) = onResult(result)
    }, exclusive = true)

    private fun start(
        promptInfo: BiometricPrompt.PromptInfo,
        cryptoObject: BiometricPrompt.CryptoObject?,
        callback: BiometricResultCallback,
        exclusive: Boolean
    ): Boolean {
        // AndroidX shows nothing (and never calls back) once the activity's state is saved, so
        // only track prompts that can actually show.
        val tracked = activity.supportFragmentManager?.isStateSaved == false
        if (tracked && !acquire(activity, exclusive)) {
            return false
        }
        val released = AtomicBoolean(false)
        val release = {
            if (tracked && released.compareAndSet(false, true)) release(activity, exclusive)
        }
        // Drop the prompt (and with it the activity) once the final result arrives.
        val releasing = object : BiometricResultCallback() {
            override fun onResult(result: BiometricResult) {
                this@BiometricAuthenticator.prompt = null
                release()
                callback.onResult(result)
            }

            override fun onAuthenticationFailed() = callback.onAuthenticationFailed()
        }
        try {
            val prompt = promptFactory(activity, releasing)
            this.prompt = prompt
            if (cryptoObject == null) {
                prompt.authenticate(promptInfo)
            } else {
                prompt.authenticate(promptInfo, cryptoObject)
            }
        } catch (e: RuntimeException) {
            release()
            throw e
        }
        return true
    }

    /** Same as the [BiometricResultCallback] variant, with a function instead. */
    fun authenticate(
        promptInfo: BiometricPrompt.PromptInfo,
        cryptoObject: BiometricPrompt.CryptoObject?,
        onResult: (BiometricResult) -> Unit
    ): Boolean = authenticate(promptInfo, cryptoObject, object : BiometricResultCallback() {
        override fun onResult(result: BiometricResult) = onResult(result)
    })

    /** Dismisses the prompt, if one is showing. The callback then receives an error result. */
    fun cancel() {
        prompt?.cancelAuthentication()
    }

    companion object {
        /** Open prompts per activity. Weak keys, so a destroyed activity is never kept. */
        private val openPrompts = WeakHashMap<FragmentActivity, OpenPrompts>()

        private class OpenPrompts(var total: Int, var exclusive: Int)

        /**
         * An exclusive prompt needs the activity to have no open prompt; any prompt needs it to
         * have no open exclusive one.
         */
        private fun acquire(activity: FragmentActivity, exclusive: Boolean): Boolean =
            synchronized(openPrompts) {
                val open = openPrompts[activity]
                if (open != null && (open.exclusive > 0 || (exclusive && open.total > 0))) {
                    return false
                }
                val counts = open ?: OpenPrompts(0, 0).also { openPrompts[activity] = it }
                counts.total++
                if (exclusive) counts.exclusive++
                true
            }

        private fun release(activity: FragmentActivity, exclusive: Boolean) {
            synchronized(openPrompts) {
                val open = openPrompts[activity] ?: return
                open.total--
                if (exclusive) open.exclusive--
                if (open.total <= 0) openPrompts.remove(activity)
            }
        }

        /**
         * Builds the prompt text. The negative button is only set when the device credential isn't
         * allowed, because the system provides the button otherwise.
         */
        fun promptInfo(
            title: String,
            subtitle: String?,
            description: String?,
            negativeButtonText: String,
            authenticators: Int
        ): BiometricPrompt.PromptInfo {
            return BiometricPrompt.PromptInfo.Builder().apply {
                setTitle(title)
                setSubtitle(subtitle)
                setDescription(description)
                if (authenticators and Authenticators.DEVICE_CREDENTIAL == 0) {
                    setNegativeButtonText(negativeButtonText)
                }
                setAllowedAuthenticators(authenticators)
            }.build()
        }
    }

    class UiThreadExecutor : Executor {
        private val handler = Handler(Looper.getMainLooper())

        override fun execute(command: Runnable) {
            handler.post(command)
        }
    }
}

/** Whether the device can authenticate the user with the requested authenticators. */
internal sealed class BiometricAvailability {
    object Available : BiometricAvailability()

    /** [biometricManagerCode] is the `BiometricManager` result, or `null` for API-level rules. */
    data class Unavailable(val reason: Reason, val biometricManagerCode: Int?) : BiometricAvailability()

    enum class Reason { DEVICE_CREDENTIAL_NEEDS_API_30, STRONG_WITH_FALLBACK_UNSUPPORTED, NOT_AVAILABLE }
}

/** The final result of a prompt. */
internal sealed class BiometricResult {
    data class Success(val cryptoObject: BiometricPrompt.CryptoObject?) : BiometricResult()

    /** [errorCode] is a `BiometricPrompt.ERROR_*` value. */
    data class Error(val errorCode: Int) : BiometricResult()
}

/**
 * Turns [BiometricPrompt] callbacks into one [BiometricResult]. `onAuthenticationFailed` (an
 * unrecognised biometric) is deliberately not handled: the prompt stays open (#1100).
 */
internal abstract class BiometricResultCallback : BiometricPrompt.AuthenticationCallback() {

    abstract fun onResult(result: BiometricResult)

    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
        onResult(BiometricResult.Success(result.cryptoObject))
    }

    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
        onResult(BiometricResult.Error(errorCode))
    }
}
