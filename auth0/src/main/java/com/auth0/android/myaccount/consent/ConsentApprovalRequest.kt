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
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Signed approval: local checks → payload → signature (with a prompt if the key needs one) →
 * `POST /consents/{id}/decide` with `signature` and `kid`. Wraps the decide request like
 * `SignUpRequest`. The SDK doesn't retry; OkHttp's single retry of a `503` with
 * `Retry-After: 0` still applies, as for every request.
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
        threadSwitcher.mainThread {
            source.sign(prepared.input, object : Callback<ByteArray, ConsentSigningException> {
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
            })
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
            threadSwitcher.mainThread {
                // Cancelled before this ran: the cancel handler found no prompt, so don't show one.
                if (!continuation.isActive) return@mainThread
                source.sign(prepared.input, object : Callback<ByteArray, ConsentSigningException> {
                    override fun onSuccess(result: ByteArray) {
                        continuation.resume(result)
                    }

                    override fun onFailure(error: ConsentSigningException) {
                        continuation.resumeWithException(wrap(error))
                    }
                })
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
            source.sign(prepared.input, object : Callback<ByteArray, ConsentSigningException> {
                override fun onSuccess(result: ByteArray) {
                    rawSignature = result
                }

                override fun onFailure(error: ConsentSigningException) {
                    signingError = error
                }
            })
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

    /** An unparseable `expires_at` is left for the server to judge. */
    private fun isExpired(): Boolean {
        return try {
            OffsetDateTime.parse(consent.expiresAt).toInstant().toEpochMilli() <= now()
        } catch (e: DateTimeParseException) {
            false
        }
    }

    internal companion object {
        private const val SIGNATURE_KEY = "signature"
        private const val KID_KEY = "kid"

        internal fun wrap(error: ConsentSigningException): MyAccountException =
            MyAccountException(error.message ?: "Consent signing failed", error)
    }
}
