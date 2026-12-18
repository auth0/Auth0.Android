package com.auth0.android.myaccount.consent

import com.auth0.android.myaccount.MyAccountException
import com.auth0.android.request.Request
import com.auth0.android.request.RequestValidator
import kotlinx.coroutines.test.runTest
import org.hamcrest.MatcherAssert.assertThat
import org.hamcrest.Matchers
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.mock
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
public class ConsentKeyRequestTest {

    private val inner = mock<Request<String, MyAccountException>>()
    private val steps = mutableListOf<String>()

    private fun request() = ConsentKeyRequest(
        inner,
        before = { steps.add("before") },
        after = { steps.add("after:$it") }
    )

    @Test
    public fun `await runs the request and the local step after it together`(): Unit = runTest {
        whenever(inner.execute()).thenReturn("ok")

        assertThat(request().await(), Matchers.`is`("ok"))

        // A blocking execute() plus [after] in one step: cancellation can't skip the local cleanup.
        assertThat(steps, Matchers.`is`(listOf("before", "after:ok")))
        verify(inner).execute()
    }

    @Test
    public fun `start runs the local steps and the request on a background thread`() {
        whenever(inner.execute()).thenReturn("ok")
        val threads = mutableListOf<String>()
        val switcher = object : com.auth0.android.request.internal.ThreadSwitcher {
            override fun mainThread(runnable: Runnable) {
                threads.add("main"); runnable.run()
            }

            override fun backgroundThread(runnable: Runnable) {
                threads.add("background"); runnable.run()
            }
        }
        val callback = com.auth0.android.util.MockMyAccountCallback<String>()

        ConsentKeyRequest(
            inner,
            before = { steps.add("before:${threads.last()}") },
            after = { steps.add("after:${threads.last()}") },
            threadSwitcher = switcher
        ).start(callback)

        assertThat(steps, Matchers.`is`(listOf("before:background", "after:background")))
        assertThat(threads, Matchers.`is`(listOf("background", "main"))) // callback on main
        assertThat(callback.getPayload(), Matchers.`is`("ok"))
    }

    @Test
    public fun `release runs after the request, but not when the local step before it failed`() {
        var released = 0
        whenever(inner.execute()).thenThrow(com.auth0.android.myaccount.MyAccountException("boom"))
        val request = ConsentKeyRequest(inner, before = {}, after = {}, release = { released++ })
        org.junit.Assert.assertThrows(MyAccountException::class.java) { request.execute() }
        assertThat(released, Matchers.`is`(1))

        val refused = ConsentKeyRequest(
            inner,
            before = { throw ConsentSigningException.REGISTRATION_IN_PROGRESS },
            after = {},
            release = { released++ }
        )
        org.junit.Assert.assertThrows(MyAccountException::class.java) { refused.execute() }
        assertThat(released, Matchers.`is`(1))
    }

    @Test
    public fun `start reports a validator's plain Auth0Exception through onFailure`() {
        whenever(inner.execute()).thenThrow(com.auth0.android.Auth0Exception("Rejected by validator"))
        val callback = com.auth0.android.util.MockMyAccountCallback<String>()

        val sync = object : com.auth0.android.request.internal.ThreadSwitcher {
            override fun mainThread(runnable: Runnable) = runnable.run()
            override fun backgroundThread(runnable: Runnable) = runnable.run()
        }
        ConsentKeyRequest(inner, before = {}, after = {}, threadSwitcher = sync).start(callback)

        assertThat(callback.getError()!!.message, Matchers.`is`("Rejected by validator"))
        assertThat(callback.getPayload(), Matchers.nullValue())
    }

    @Test
    public fun `validators are forwarded to the wrapped request`() {
        val validator = mock<RequestValidator>()
        val request = request()

        assertThat(request.addValidator(validator), Matchers.sameInstance(request))
        verify(inner).addValidator(validator)
    }
}
