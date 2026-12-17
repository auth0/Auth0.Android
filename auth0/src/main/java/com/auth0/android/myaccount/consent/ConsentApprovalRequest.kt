package com.auth0.android.myaccount.consent

import com.auth0.android.callback.Callback
import com.auth0.android.myaccount.MyAccountException
import com.auth0.android.request.Request
import com.auth0.android.request.RequestValidator
import com.auth0.android.request.internal.CommonThreadSwitcher
import com.auth0.android.request.internal.ThreadSwitcher
import com.auth0.android.result.Consent
import com.auth0.android.result.ConsentDecision
import kotlinx.coroutines.suspendCancellableCoroutine
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Signed approval: local checks → payload → signature (with a prompt if the key needs one) →
 * `POST /consents/{id}/decide` with `signature` and `kid`. Wraps the decide request like
 * `SignUpRequest`. The SDK doesn't retry a decision itself; the transport's DPoP nonce retry
 * and OkHttp's single `503` / `Retry-After: 0` retry still apply, as for every request.
 */
internal class ConsentApprovalRequest(
    private val decideRequest: Request<ConsentDecision, MyAccountException>,
    private val consent: Consent,
    private val source: ConsentSignatureSource,
    private val threadSwitcher: ThreadSwitcher = CommonThreadSwitcher.getInstance(),
    private val now: () -> Long = System::currentTimeMillis
) : Request<ConsentDecision, MyAccountException> {

    private class Prepared(val kid: String, val signingInput: String) {
        val input: ByteArray get() = signingInput.toByteArray(Charsets.UTF_8)
    }

    override fun start(callback: Callback<ConsentDecision, MyAccountException>) {
        val prepared = try {
            prepare()
        } catch (e: ConsentSigningException) {
            threadSwitcher.mainThread { callback.onFailure(wrap(e)) }
            return
        }
        onSigningThread {
            source.sign(prepared.input, FirstResultOnly(object : Callback<ByteArray, ConsentSigningException> {
                override fun onSuccess(result: ByteArray) {
                    try {
                        attachSignature(prepared, result)
                    } catch (e: ConsentSigningException) {
                        threadSwitcher.mainThread { callback.onFailure(wrap(e)) }
                        return
                    }
                    decideRequest.start(callback)
                }

                override fun onFailure(error: ConsentSigningException) {
                    threadSwitcher.mainThread { callback.onFailure(wrap(error)) }
                }
            }))
        }
    }

    @JvmSynthetic
    @Throws(MyAccountException::class)
    override suspend fun await(): ConsentDecision {
        val prepared = try {
            prepare()
        } catch (e: ConsentSigningException) {
            throw wrap(e)
        }
        val rawSignature = suspendCancellableCoroutine<ByteArray> { continuation ->
            continuation.invokeOnCancellation { threadSwitcher.mainThread { source.cancel() } }
            onSigningThread {
                // Cancelled before this ran: the cancel handler found no prompt, so don't show one.
                if (!continuation.isActive) return@onSigningThread
                source.sign(prepared.input, FirstResultOnly(object : Callback<ByteArray, ConsentSigningException> {
                    override fun onSuccess(result: ByteArray) {
                        // Copied: an app signer may reuse its buffer after calling back.
                        continuation.resume(result.copyOf())
                    }

                    override fun onFailure(error: ConsentSigningException) {
                        continuation.resumeWithException(wrap(error))
                    }
                }))
            }
        }
        try {
            attachSignature(prepared, rawSignature)
        } catch (e: ConsentSigningException) {
            throw wrap(e)
        }
        return decideRequest.await()
    }

    @Throws(MyAccountException::class)
    override fun execute(): ConsentDecision {
        try {
            val prepared = prepare()
            if (source.requiresPrompt) {
                throw ConsentSigningException.PROMPT_REQUIRES_ASYNC
            }
            var rawSignature: ByteArray? = null
            var signingError: ConsentSigningException? = null
            source.sign(prepared.input, FirstResultOnly(object : Callback<ByteArray, ConsentSigningException> {
                override fun onSuccess(result: ByteArray) {
                    rawSignature = result.copyOf()
                }

                override fun onFailure(error: ConsentSigningException) {
                    signingError = error
                }
            }))
            signingError?.let { throw it }
            // A ConsentSigner that completes later can't be used from a blocking call.
            attachSignature(
                prepared,
                rawSignature ?: throw ConsentSigningException.PROMPT_REQUIRES_ASYNC
            )
        } catch (e: ConsentSigningException) {
            throw wrap(e)
        }
        return decideRequest.execute()
    }

    override fun addParameters(parameters: Map<String, String>): Request<ConsentDecision, MyAccountException> {
        decideRequest.addParameters(parameters)
        return this
    }

    override fun addParameter(name: String, value: String): Request<ConsentDecision, MyAccountException> {
        decideRequest.addParameter(name, value)
        return this
    }

    override fun addParameter(name: String, value: Any): Request<ConsentDecision, MyAccountException> {
        decideRequest.addParameter(name, value)
        return this
    }

    override fun addHeader(name: String, value: String): Request<ConsentDecision, MyAccountException> {
        decideRequest.addHeader(name, value)
        return this
    }

    override fun addValidator(validator: RequestValidator): Request<ConsentDecision, MyAccountException> {
        decideRequest.addValidator(validator)
        return this
    }

    /**
     * Only a prompt needs the main thread. Signing without one (a Keystore key without user
     * authentication, or an app [ConsentSigner]) runs on a background thread.
     */
    private fun onSigningThread(block: () -> Unit) {
        val runnable = Runnable(block)
        if (source.requiresPrompt) threadSwitcher.mainThread(runnable) else threadSwitcher.backgroundThread(runnable)
    }

    /** Passes on the first result only, so a signer that calls back twice can't send or resume twice. */
    private class FirstResultOnly(
        private val delegate: Callback<ByteArray, ConsentSigningException>
    ) : Callback<ByteArray, ConsentSigningException> {
        private val done = AtomicBoolean(false)

        override fun onSuccess(result: ByteArray) {
            if (done.compareAndSet(false, true)) delegate.onSuccess(result)
        }

        override fun onFailure(error: ConsentSigningException) {
            if (done.compareAndSet(false, true)) delegate.onFailure(error)
        }
    }

    private fun prepare(): Prepared {
        val payload = ConsentJws.payload(consent)
        if (isExpired()) {
            throw ConsentSigningException.CONSENT_EXPIRED
        }
        val kid = source.prepare()
        return Prepared(kid, ConsentJws.signingInput(kid, payload))
    }

    private fun attachSignature(prepared: Prepared, rawSignature: ByteArray) {
        // Checked again: the consent may have expired while the user was authenticating.
        if (isExpired()) {
            throw ConsentSigningException.CONSENT_EXPIRED
        }
        val jws = ConsentJws.compact(prepared.signingInput, rawSignature)
        decideRequest.addParameter(SIGNATURE_KEY, jws)
        decideRequest.addParameter(KID_KEY, prepared.kid)
    }

    /**
     * `true` only when the consent expired more than [EXPIRY_LEEWAY_MS] ago by the device clock, so
     * a fast device clock doesn't reject a consent that's still valid. Anything closer, and an
     * unparseable `expires_at`, is left for the server, whose clock decides (it answers `404`).
     */
    private fun isExpired(): Boolean {
        return try {
            OffsetDateTime.parse(consent.expiresAt).toInstant().toEpochMilli() + EXPIRY_LEEWAY_MS <= now()
        } catch (e: DateTimeParseException) {
            false
        }
    }

    internal companion object {
        private const val SIGNATURE_KEY = "signature"
        private const val KID_KEY = "kid"

        /** Tolerated device clock difference for the local expiry check. */
        internal const val EXPIRY_LEEWAY_MS = 60_000L

        internal fun wrap(error: ConsentSigningException): MyAccountException =
            MyAccountException(error.message ?: "Consent signing failed", error)
    }
}
