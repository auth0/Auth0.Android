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
    public fun `validators are forwarded to the wrapped request`() {
        val validator = mock<RequestValidator>()
        val request = request()

        assertThat(request.addValidator(validator), Matchers.sameInstance(request))
        verify(inner).addValidator(validator)
    }
}
