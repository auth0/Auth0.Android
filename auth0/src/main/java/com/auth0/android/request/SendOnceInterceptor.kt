package com.auth0.android.request

import com.auth0.android.dpop.DPoPUtil
import okhttp3.Interceptor
import okhttp3.MediaType
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.Response
import okio.BufferedSink
import java.io.IOException
import java.net.HttpURLConnection
import java.net.ProtocolException

/**
 * Keeps OkHttp from sending a DPoP request again after a connection failure, because the server can
 * reject a proof it has already seen. OkHttp can still try the next IP address when it fails to
 * connect, as nothing has been sent by then.
 * https://auth0team.atlassian.net/browse/ESD-56048.
 *
 * Add it after the logging interceptor, which omits one-shot bodies, and together with [Network].
 */
// TODO: This should be replaced with the chain.retryOnConnectionFailure() API when we update to OkHttp 5+
internal class SendOnceInterceptor : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        var request = chain.request()
        if (!isDPoPRequest(request)) {
            return chain.proceed(request)
        }
        request.body?.let {
            request = request.newBuilder().method(request.method, it.toOneShot()).build()
        }
        val response = try {
            chain.proceed(request)
        } catch (e: NonRetryableException) {
            throw e.cause.apply { e.suppressed.forEach(::addSuppressed) }
        }
        if (response.code != HIDDEN_CLIENT_TIMEOUT) {
            return response
        }
        return response.newBuilder().code(HttpURLConnection.HTTP_CLIENT_TIMEOUT).build()
    }

    /**
     * Covers requests without a body, which can't be one-shot. Network interceptors run once there
     * is a connection, so the request may have been sent when this one sees a failure.
     */
    internal class Network : Interceptor {
        override fun intercept(chain: Interceptor.Chain): Response {
            val request = chain.request()
            if (!isDPoPRequest(request) || request.body != null) {
                return chain.proceed(request)
            }
            val response = try {
                chain.proceed(request)
            } catch (e: IOException) {
                throw NonRetryableException(e)
            }
            if (response.code != HttpURLConnection.HTTP_CLIENT_TIMEOUT) {
                return response
            }
            return response.newBuilder().code(HIDDEN_CLIENT_TIMEOUT).build()
        }
    }

    // OkHttp never retries after a ProtocolException
    private class NonRetryableException(override val cause: IOException) : ProtocolException()

    private companion object {
        /**
         * OkHttp resends a request without a body after a 408, with the same proof. To stop that,
         * [Network] hides the 408 from OkHttp and [SendOnceInterceptor] restores it before the
         * response leaves the client. This needs [Network] added as a network interceptor and
         * [SendOnceInterceptor] as the last application interceptor, as [DefaultClient] does: an
         * interceptor between the two would see this code instead of the 408.
         * Covered by `DefaultClientTest.shouldNotResendDPoPGetRequestOnRequestTimeout`.
         */
        private const val HIDDEN_CLIENT_TIMEOUT = 1408

        private fun isDPoPRequest(request: Request): Boolean =
            request.header(DPoPUtil.DPOP_HEADER) != null

        // OkHttp doesn't resend a one-shot body once it started sending it, and doesn't follow up
        // with a request that sends the body again (a 307 or 308 redirect, a 421, a 503 with
        // Retry-After: 0).
        private fun RequestBody.toOneShot(): RequestBody {
            val body = this
            return object : RequestBody() {
                override fun contentType(): MediaType? = body.contentType()
                override fun contentLength(): Long = body.contentLength()
                override fun writeTo(sink: BufferedSink) = body.writeTo(sink)
                override fun isOneShot(): Boolean = true
            }
        }
    }
}
