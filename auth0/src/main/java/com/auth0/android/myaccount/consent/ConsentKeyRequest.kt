package com.auth0.android.myaccount.consent

import com.auth0.android.Auth0Exception
import com.auth0.android.callback.Callback
import com.auth0.android.myaccount.MyAccountException
import com.auth0.android.request.Request
import com.auth0.android.request.RequestValidator
import com.auth0.android.request.internal.CommonThreadSwitcher
import com.auth0.android.request.internal.ThreadSwitcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Wraps a key request with a local step before it ([before]: checks, adding the JWK) and after a
 * successful response ([after]: saving or removing local metadata). Used by register and by
 * delete. Nothing local changes when the request fails. [release] runs once the request has
 * finished, if [before] succeeded.
 *
 * The local steps do Keystore and preferences I/O, so every mode runs them off the main thread:
 * `start()` runs the whole request on a background thread and calls back on the main thread.
 */
internal class ConsentKeyRequest<T>(
    private val request: Request<T, MyAccountException>,
    private val before: (Request<T, MyAccountException>) -> Unit,
    private val after: (T) -> Unit,
    private val release: () -> Unit = {},
    private val threadSwitcher: ThreadSwitcher = CommonThreadSwitcher.getInstance()
) : Request<T, MyAccountException> {

    override fun start(callback: Callback<T, MyAccountException>) {
        threadSwitcher.backgroundThread {
            val result = try {
                execute()
            } catch (e: Auth0Exception) {
                // Like BaseRequest.start: a validator may throw any Auth0Exception.
                val error = e as? MyAccountException ?: MyAccountException(e.message ?: "The request failed", e)
                threadSwitcher.mainThread { callback.onFailure(error) }
                return@backgroundThread
            }
            threadSwitcher.mainThread { callback.onSuccess(result) }
        }
    }

    @JvmSynthetic
    @Throws(MyAccountException::class)
    override suspend fun await(): T {
        // One blocking step, so a cancellation after the server's response can't skip [after].
        return withContext(Dispatchers.IO) { execute() }
    }

    @Throws(MyAccountException::class)
    override fun execute(): T {
        runLocal { before(request) }
        try {
            val result = request.execute()
            runLocal { after(result) }
            return result
        } finally {
            release()
        }
    }

    override fun addParameters(parameters: Map<String, String>): Request<T, MyAccountException> {
        request.addParameters(parameters)
        return this
    }

    override fun addParameter(name: String, value: String): Request<T, MyAccountException> {
        request.addParameter(name, value)
        return this
    }

    override fun addParameter(name: String, value: Any): Request<T, MyAccountException> {
        request.addParameter(name, value)
        return this
    }

    override fun addHeader(name: String, value: String): Request<T, MyAccountException> {
        request.addHeader(name, value)
        return this
    }

    override fun addValidator(validator: RequestValidator): Request<T, MyAccountException> {
        request.addValidator(validator)
        return this
    }

    private inline fun runLocal(block: () -> Unit) {
        try {
            block()
        } catch (e: ConsentSigningException) {
            throw ConsentApprovalRequest.wrap(e)
        }
    }
}
