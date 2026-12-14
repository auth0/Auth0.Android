package com.auth0.android.myaccount.consent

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
 * delete. Nothing local changes when the request fails.
 */
internal class ConsentKeyRequest<T>(
    private val request: Request<T, MyAccountException>,
    private val before: (Request<T, MyAccountException>) -> Unit,
    private val after: (T) -> Unit,
    private val threadSwitcher: ThreadSwitcher = CommonThreadSwitcher.getInstance()
) : Request<T, MyAccountException> {

    override fun start(callback: Callback<T, MyAccountException>) {
        try {
            before(request)
        } catch (e: ConsentSigningException) {
            threadSwitcher.mainThread { callback.onFailure(ConsentApprovalRequest.wrap(e)) }
            return
        }
        request.start(object : Callback<T, MyAccountException> {
            override fun onSuccess(result: T) {
                try {
                    after(result)
                } catch (e: ConsentSigningException) {
                    callback.onFailure(ConsentApprovalRequest.wrap(e))
                    return
                }
                callback.onSuccess(result)
            }

            override fun onFailure(error: MyAccountException) {
                callback.onFailure(error)
            }
        })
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
        val result = request.execute()
        runLocal { after(result) }
        return result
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
