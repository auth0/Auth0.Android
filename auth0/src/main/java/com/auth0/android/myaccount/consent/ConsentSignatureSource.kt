package com.auth0.android.myaccount.consent

import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import com.auth0.android.callback.Callback
import com.auth0.android.request.internal.Jwt
import com.google.gson.JsonParseException
import com.google.gson.JsonParser
import java.lang.ref.WeakReference
import java.security.SignatureException

/** Where a consent signature comes from: an SDK-managed key or an app [ConsentSigner]. */
internal abstract class ConsentSignatureSource {
    /** `true` when signing shows a prompt, so it can't run from `execute()`. */
    abstract val requiresPrompt: Boolean

    /** Runs the local checks and returns the `kid`. Throws [ConsentSigningException]. */
    abstract fun prepare(): String

    /**
     * Delivers the raw `R || S` signature of [input]. Called on the main thread when
     * [requiresPrompt], otherwise on a background thread. May complete on any thread.
     */
    abstract fun sign(input: ByteArray, callback: Callback<ByteArray, ConsentSigningException>)

    /** Cancels a prompt in progress, if any. */
    open fun cancel() {}
}

internal class KeySignatureSource(
    private val key: ConsentSigningKey,
    private val accessToken: String,
    activity: FragmentActivity,
    private val options: ConsentPromptOptions,
    private val promptSigner: ConsentPromptSigner
) : ConsentSignatureSource() {

    private val activityRef = WeakReference(activity)
    private var cancelPrompt: (() -> Unit)? = null

    override val requiresPrompt: Boolean
        get() = key.requiresUserAuthentication

    override fun prepare(): String {
        val kid = key.kid ?: throw ConsentSigningException.KEY_NOT_REGISTERED
        val registeredSubject = key.registeredSubject
        val currentSubject = accessTokenSubject(accessToken)
        if (registeredSubject != null && currentSubject != null && registeredSubject != currentSubject) {
            throw ConsentSigningException.KEY_BELONGS_TO_ANOTHER_USER
        }
        if (requiresPrompt && availableActivity() == null) {
            throw ConsentSigningException.NO_ACTIVITY
        }
        return kid
    }

    override fun sign(input: ByteArray, callback: Callback<ByteArray, ConsentSigningException>) {
        val signature = try {
            key.initSignature()
        } catch (e: ConsentSigningException) {
            callback.onFailure(e)
            return
        }
        if (!requiresPrompt) {
            val rawSignature = try {
                signature.update(input)
                ConsentJws.derToRaw(signature.sign())
            } catch (e: SignatureException) {
                callback.onFailure(ConsentSigningException(ConsentSigningException.Code.SIGNING_FAILED, e))
                return
            } catch (e: ConsentSigningException) {
                callback.onFailure(e)
                return
            }
            callback.onSuccess(rawSignature)
            return
        }
        val activity = availableActivity()
        if (activity == null) {
            callback.onFailure(ConsentSigningException.NO_ACTIVITY)
            return
        }
        // The cancel handle reaches the activity, so drop it once the prompt has a result.
        val releasing = object : Callback<ByteArray, ConsentSigningException> {
            override fun onSuccess(result: ByteArray) {
                cancelPrompt = null
                callback.onSuccess(result)
            }

            override fun onFailure(error: ConsentSigningException) {
                cancelPrompt = null
                callback.onFailure(error)
            }
        }
        cancelPrompt =
            promptSigner.sign(activity, key.protection, options, signature, input, releasing)
    }

    override fun cancel() {
        cancelPrompt?.invoke()
    }

    /**
     * The activity, if it can show a prompt now. `BiometricPrompt` silently does nothing for an
     * activity in the background (its state already saved), and the request would never complete.
     */
    private fun availableActivity(): FragmentActivity? =
        activityRef.get()?.takeIf {
            !it.isDestroyed && !it.isFinishing &&
                    it.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) &&
                    !it.supportFragmentManager.isStateSaved
        }
}

internal class AppSignatureSource(private val signer: ConsentSigner) : ConsentSignatureSource() {
    override val requiresPrompt: Boolean = false

    override fun prepare(): String = signer.kid

    override fun sign(input: ByteArray, callback: Callback<ByteArray, ConsentSigningException>) {
        signer.sign(input, callback)
    }
}

/** The `sub` claim of a JWT access token, or `null` if the token can't be decoded (e.g. opaque). */
internal fun accessTokenSubject(accessToken: String): String? {
    return try {
        val payload = JsonParser.parseString(Jwt.decodeBase64(Jwt.splitToken(accessToken)[1]))
        if (!payload.isJsonObject) return null
        payload.asJsonObject.get("sub")?.takeIf { it.isJsonPrimitive }?.asString
    } catch (e: IllegalArgumentException) {
        null
    } catch (e: JsonParseException) {
        null
    }
}
