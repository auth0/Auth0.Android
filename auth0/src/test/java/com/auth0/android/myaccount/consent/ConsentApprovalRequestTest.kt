package com.auth0.android.myaccount.consent

import com.auth0.android.callback.Callback
import com.auth0.android.myaccount.MyAccountException
import com.auth0.android.request.Request
import com.auth0.android.request.RequestValidator
import com.auth0.android.request.internal.ThreadSwitcher
import com.auth0.android.result.Consent
import com.auth0.android.result.ConsentDecision
import com.auth0.android.result.ConsentDecisionStatus
import com.auth0.android.util.CommonThreadSwitcherRule
import com.auth0.android.util.MockMyAccountCallback
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import org.hamcrest.MatcherAssert.assertThat
import org.hamcrest.Matchers
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
public class ConsentApprovalRequestTest {

    @get:Rule
    public val threadSwitcherRule: CommonThreadSwitcherRule = CommonThreadSwitcherRule()

    private lateinit var decideRequest: Request<ConsentDecision, MyAccountException>
    private lateinit var source: FakeSource
    private val decision = ConsentDecision("cns_123", ConsentDecisionStatus.APPROVED)

    /** Signs immediately unless [deferred]; records cancellation. */
    private class FakeSource : ConsentSignatureSource() {
        override var requiresPrompt: Boolean = false
        var prepareError: ConsentSigningException? = null
        var signError: ConsentSigningException? = null
        var signature: ByteArray = ByteArray(64) { 1 }
        var deferred = false
        var signCalls = 0
        var cancelled = false
        var pending: Callback<ByteArray, ConsentSigningException>? = null

        override fun prepare(): String {
            prepareError?.let { throw it }
            return "csk_1"
        }

        override fun sign(input: ByteArray, callback: Callback<ByteArray, ConsentSigningException>) {
            signCalls++
            when {
                deferred -> pending = callback
                signError != null -> callback.onFailure(signError!!)
                else -> callback.onSuccess(signature)
            }
        }

        override fun cancel() {
            cancelled = true
        }
    }

    @Before
    public fun setUp() {
        decideRequest = mock()
        whenever(decideRequest.addParameter(any(), any<String>())).thenReturn(decideRequest)
        whenever(decideRequest.addParameter(any(), any<Any>())).thenReturn(decideRequest)
        whenever(decideRequest.execute()).thenReturn(decision)
        source = FakeSource()
    }

    private fun request(consent: Consent = ConsentFixtures.consent(), now: Long = System.currentTimeMillis()) =
        ConsentApprovalRequest(decideRequest, consent, source, now = { now })

    private fun capturedJws(): String {
        val captor = argumentCaptor<String>()
        verify(decideRequest).addParameter(eq("signature"), captor.capture())
        verify(decideRequest).addParameter("kid", "csk_1")
        return captor.firstValue
    }

    private fun executeForError(block: () -> Unit): MyAccountException {
        try {
            block()
        } catch (e: MyAccountException) {
            return e
        }
        throw AssertionError("Expected a MyAccountException")
    }

    @Test
    public fun `execute signs the payload and sends signature and kid`() {
        val result = request().execute()

        assertThat(result, Matchers.`is`(decision))
        val parts = capturedJws().split(".")
        assertThat(
            String(ConsentFixtures.base64UrlDecode(parts[0])),
            Matchers.`is`("""{"alg":"ES256","kid":"csk_1"}""")
        )
        assertThat(
            String(ConsentFixtures.base64UrlDecode(parts[1])),
            Matchers.`is`(String(ConsentJws.payload(ConsentFixtures.consent())))
        )
        assertThat(ConsentFixtures.base64UrlDecode(parts[2]).size, Matchers.`is`(64))
    }

    @Test
    public fun `consents without authorization_details fail before signing or sending`() {
        listOf(ConsentFixtures.consentWith(null), ConsentFixtures.consentWith("[]")).forEach { consent ->
            val error = executeForError { request(consent).execute() }
            assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.NOT_A_RICH_CONSENT))
        }
        assertThat(source.signCalls, Matchers.`is`(0))
        verify(decideRequest, never()).execute()
    }

    @Test
    public fun `expired consents fail before signing`() {
        val consent = ConsentFixtures.consentWith("""[{"type":"t"}]""", expiresAt = "2026-01-01T00:00:00Z")

        val error = executeForError { request(consent, now = 1_800_000_000_000L).execute() }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.CONSENT_EXPIRED))
        assertThat(source.signCalls, Matchers.`is`(0))
    }

    @Test
    public fun `an unparseable expires_at is left to the server`() {
        val consent = ConsentFixtures.consentWith("""[{"type":"t"}]""", expiresAt = "not-a-date")

        assertThat(request(consent).execute(), Matchers.`is`(decision))
    }

    @Test
    public fun `source check failures are reported without sending`() {
        source.prepareError = ConsentSigningException.KEY_NOT_REGISTERED

        val error = executeForError { request().execute() }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.KEY_NOT_REGISTERED))
        assertThat(error.message, Matchers.`is`(ConsentSigningException.KEY_NOT_REGISTERED.message))
        verify(decideRequest, never()).execute()
    }

    @Test
    public fun `execute refuses keys that need a prompt`() {
        source.requiresPrompt = true

        val error = executeForError { request().execute() }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.PROMPT_REQUIRES_ASYNC))
        assertThat(source.signCalls, Matchers.`is`(0))
    }

    @Test
    public fun `execute refuses signers that complete later`() {
        source.deferred = true

        val error = executeForError { request().execute() }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.PROMPT_REQUIRES_ASYNC))
        verify(decideRequest, never()).execute()
    }

    @Test
    public fun `execute reports signing failures`() {
        source.signError = ConsentSigningException.USER_CANCELLED

        val error = executeForError { request().execute() }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.USER_CANCELLED))
        verify(decideRequest, never()).execute()
    }

    @Test
    public fun `execute reports a malformed signature`() {
        source.signature = ByteArray(10)

        val error = executeForError { request().execute() }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.SIGNING_FAILED))
    }

    @Test
    public fun `start signs and then starts the decide request`() {
        whenever(decideRequest.start(any())).doAnswer {
            it.getArgument<Callback<ConsentDecision, MyAccountException>>(0).onSuccess(decision)
        }
        val callback = MockMyAccountCallback<ConsentDecision>()

        request().start(callback)

        assertThat(callback.getPayload(), Matchers.`is`(decision))
        capturedJws()
    }

    @Test
    public fun `start reports local check failures`() {
        val callback = MockMyAccountCallback<ConsentDecision>()

        request(ConsentFixtures.consentWith(null)).start(callback)

        assertThat(callback.getError()!!.consentSigningError, Matchers.`is`(ConsentSigningException.NOT_A_RICH_CONSENT))
        verify(decideRequest, never()).start(any())
    }

    @Test
    public fun `start reports signing failures`() {
        source.signError = ConsentSigningException.LOCKED_OUT
        val callback = MockMyAccountCallback<ConsentDecision>()

        request().start(callback)

        assertThat(callback.getError()!!.consentSigningError, Matchers.`is`(ConsentSigningException.LOCKED_OUT))
        verify(decideRequest, never()).start(any())
    }

    @Test
    public fun `start reports a malformed signature`() {
        source.signature = ByteArray(1)
        val callback = MockMyAccountCallback<ConsentDecision>()

        request().start(callback)

        assertThat(callback.getError()!!.consentSigningError, Matchers.`is`(ConsentSigningException.SIGNING_FAILED))
    }

    @Test
    public fun `start works with keys that need a prompt`() {
        source.requiresPrompt = true
        val callback = MockMyAccountCallback<ConsentDecision>()

        request().start(callback)

        assertThat(source.signCalls, Matchers.`is`(1))
        verify(decideRequest).start(any())
    }

    @Test
    public fun `await signs and then awaits the decide request`(): Unit = runTest {
        // Mockito can't stub the synthetic suspend await(), so use a hand-written request.
        val awaitable = AwaitableRequest(decision)
        val request = ConsentApprovalRequest(awaitable, ConsentFixtures.consent(), source)

        assertThat(request.await(), Matchers.`is`(decision))
        assertThat(awaitable.parameters["kid"], Matchers.`is`<Any>("csk_1"))
        assertThat((awaitable.parameters["signature"] as String).split(".").size, Matchers.`is`(3))
    }

    private class AwaitableRequest(private val result: ConsentDecision) :
        Request<ConsentDecision, MyAccountException> {
        val parameters = mutableMapOf<String, Any>()
        override fun start(callback: Callback<ConsentDecision, MyAccountException>) =
            callback.onSuccess(result)

        override suspend fun await(): ConsentDecision = result
        override fun execute(): ConsentDecision = result
        override fun addParameters(parameters: Map<String, String>) =
            apply { this.parameters.putAll(parameters) }

        override fun addParameter(name: String, value: String) =
            apply { parameters[name] = value }

        override fun addParameter(name: String, value: Any) =
            apply { parameters[name] = value }

        override fun addHeader(name: String, value: String) = this
    }

    @Test
    public fun `await reports local and signing failures`(): Unit = runTest {
        val checkError = try {
            request(ConsentFixtures.consentWith("[]")).await()
            null
        } catch (e: MyAccountException) {
            e
        }
        assertThat(checkError!!.consentSigningError, Matchers.`is`(ConsentSigningException.NOT_A_RICH_CONSENT))

        source.signError = ConsentSigningException.USER_CANCELLED
        val signError = try {
            request().await()
            null
        } catch (e: MyAccountException) {
            e
        }
        assertThat(signError!!.consentSigningError, Matchers.`is`(ConsentSigningException.USER_CANCELLED))

        source.signError = null
        source.signature = ByteArray(3)
        val malformed = try {
            request().await()
            null
        } catch (e: MyAccountException) {
            e
        }
        assertThat(malformed!!.consentSigningError, Matchers.`is`(ConsentSigningException.SIGNING_FAILED))
    }

    @Test
    public fun `cancelling await cancels the prompt`(): Unit = runTest {
        source.deferred = true

        val job = async(start = CoroutineStart.UNDISPATCHED) { request().await() }
        job.cancel()

        assertThat(source.cancelled, Matchers.`is`(true))
        verify(decideRequest, never()).execute()
    }

    @Test
    public fun `await cancelled before signing starts shows no prompt`(): Unit = runTest {
        val queued = mutableListOf<Runnable>()
        val switcher = object : ThreadSwitcher {
            override fun mainThread(runnable: Runnable) {
                queued.add(runnable)
            }

            override fun backgroundThread(runnable: Runnable) = runnable.run()
        }
        source.requiresPrompt = true // the prompt is posted to the main thread
        val request = ConsentApprovalRequest(decideRequest, ConsentFixtures.consent(), source, switcher)

        val job = async(start = CoroutineStart.UNDISPATCHED) { request.await() }
        job.cancel()
        queued.toList().forEach { it.run() }

        assertThat(source.signCalls, Matchers.`is`(0))
        verify(decideRequest, never()).execute()
    }

    @Test
    public fun `a consent that expires while signing is not sent`() {
        val consent = ConsentFixtures.consentWith("""[{"type":"t"}]""", expiresAt = "2026-01-01T00:00:00Z")
        var clock = 1_700_000_000_000L
        val signing = object : ConsentSignatureSource() {
            override val requiresPrompt = false
            override fun prepare() = "csk_1"
            override fun sign(input: ByteArray, callback: Callback<ByteArray, ConsentSigningException>) {
                clock = 1_800_000_000_000L // the user took past expires_at
                callback.onSuccess(ByteArray(64) { 1 })
            }
        }

        val error = executeForError {
            ConsentApprovalRequest(decideRequest, consent, signing, now = { clock }).execute()
        }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.CONSENT_EXPIRED))
        verify(decideRequest, never()).execute()
    }

    /** A signer that calls back twice: a signature, then [second]. */
    private class TwiceSource(private val second: (Callback<ByteArray, ConsentSigningException>) -> Unit) :
        ConsentSignatureSource() {
        override val requiresPrompt = false
        override fun prepare() = "csk_1"
        override fun sign(input: ByteArray, callback: Callback<ByteArray, ConsentSigningException>) {
            callback.onSuccess(ByteArray(64) { 1 })
            second(callback)
        }
    }

    private val callsBackTwice = listOf<(Callback<ByteArray, ConsentSigningException>) -> Unit>(
        { it.onSuccess(ByteArray(64) { 2 }) },
        { it.onFailure(ConsentSigningException.USER_CANCELLED) }
    )

    @Test
    public fun `start uses only the first result of a signer that calls back twice`() {
        whenever(decideRequest.start(any())).doAnswer {
            it.getArgument<Callback<ConsentDecision, MyAccountException>>(0).onSuccess(decision)
        }
        callsBackTwice.forEach { second ->
            val callback = MockMyAccountCallback<ConsentDecision>()

            ConsentApprovalRequest(decideRequest, ConsentFixtures.consent(), TwiceSource(second)).start(callback)

            assertThat(callback.getPayload(), Matchers.`is`(decision))
            assertThat(callback.getError(), Matchers.nullValue())
        }
        verify(decideRequest, org.mockito.kotlin.times(2)).start(any()) // once per request, not twice
    }

    @Test
    public fun `await uses only the first result of a signer that calls back twice`(): Unit = runTest {
        callsBackTwice.forEach { second ->
            val awaitable = AwaitableRequest(decision)
            val request = ConsentApprovalRequest(awaitable, ConsentFixtures.consent(), TwiceSource(second))

            assertThat(request.await(), Matchers.`is`(decision)) // no "Already resumed" crash
        }
    }

    @Test
    public fun `execute uses only the first result of a signer that calls back twice`() {
        callsBackTwice.forEach { second ->
            val result = ConsentApprovalRequest(decideRequest, ConsentFixtures.consent(), TwiceSource(second)).execute()
            assertThat(result, Matchers.`is`(decision))
        }
        verify(decideRequest, org.mockito.kotlin.times(2)).execute()
    }

    @Test
    public fun `the local expiry check tolerates a minute of device clock difference`() {
        val expiresAt = 1_800_000_000_000L
        val consent = ConsentFixtures.consentWith(
            """[{"type":"t"}]""",
            expiresAt = java.time.Instant.ofEpochMilli(expiresAt).toString()
        )

        // Expired 59 s ago by the device clock: sent, the server's clock decides.
        assertThat(request(consent, now = expiresAt + 59_000).execute(), Matchers.`is`(decision))
        // Expired 61 s ago: refused locally.
        val error = executeForError { request(consent, now = expiresAt + 61_000).execute() }
        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.CONSENT_EXPIRED))
    }

    @Test
    public fun `only signing that needs a prompt runs on the main thread`() {
        val ran = mutableListOf<String>()
        val switcher = object : ThreadSwitcher {
            override fun mainThread(runnable: Runnable) {
                ran.add("main"); runnable.run()
            }

            override fun backgroundThread(runnable: Runnable) {
                ran.add("background"); runnable.run()
            }
        }
        val callback = MockMyAccountCallback<ConsentDecision>()

        ConsentApprovalRequest(decideRequest, ConsentFixtures.consent(), source, switcher).start(callback)
        assertThat(ran, Matchers.`is`(listOf("background")))

        ran.clear()
        source.requiresPrompt = true
        ConsentApprovalRequest(decideRequest, ConsentFixtures.consent(), source, switcher).start(callback)
        assertThat(ran, Matchers.`is`(listOf("main")))
    }

    /** A signer that clears its buffer once the callback returns. */
    private class ReusingSource : ConsentSignatureSource() {
        override val requiresPrompt = false
        override fun prepare() = "csk_1"
        override fun sign(input: ByteArray, callback: Callback<ByteArray, ConsentSigningException>) {
            val buffer = ByteArray(64) { 7 }
            callback.onSuccess(buffer)
            buffer.fill(0)
        }
    }

    private fun signatureBytes(jws: String) = ConsentFixtures.base64UrlDecode(jws.split(".")[2])

    @Test
    public fun `await and execute keep the signature even if the signer reuses its buffer`(): Unit = runTest {
        val awaitable = AwaitableRequest(decision)
        ConsentApprovalRequest(awaitable, ConsentFixtures.consent(), ReusingSource()).await()
        assertThat(signatureBytes(awaitable.parameters["signature"] as String).all { it == 7.toByte() }, Matchers.`is`(true))

        ConsentApprovalRequest(decideRequest, ConsentFixtures.consent(), ReusingSource()).execute()
        assertThat(signatureBytes(capturedJws()).all { it == 7.toByte() }, Matchers.`is`(true))
    }

    @Test
    public fun `validators are forwarded to the decide request`() {
        val validator = mock<RequestValidator>()
        val request = request()

        assertThat(request.addValidator(validator), Matchers.sameInstance(request))
        verify(decideRequest).addValidator(validator)
    }

    @Test
    public fun `parameters and headers are forwarded to the decide request`() {
        val request = request()

        assertThat(request.addParameter("a", "b"), Matchers.sameInstance(request))
        assertThat(request.addParameter("c", 1 as Any), Matchers.sameInstance(request))
        assertThat(request.addParameters(mapOf("d" to "e")), Matchers.sameInstance(request))
        assertThat(request.addHeader("h", "v"), Matchers.sameInstance(request))
        verify(decideRequest).addParameter("a", "b")
        verify(decideRequest).addParameter("c", 1 as Any)
        verify(decideRequest).addParameters(mapOf("d" to "e"))
        verify(decideRequest).addHeader("h", "v")
    }

    @Test
    public fun `signing failure wraps keep the ConsentSigningException as cause`() {
        val wrapped = ConsentApprovalRequest.wrap(ConsentSigningException.KEY_INVALIDATED)

        assertThat(wrapped.cause, Matchers.`is`<Throwable>(ConsentSigningException.KEY_INVALIDATED))
        assertThat(wrapped.isNetworkError, Matchers.`is`(false))
        assertThrows(MyAccountException::class.java) { throw wrapped }
    }

    @Test
    public fun `wrapped local errors name the local error in getCode and getDescription`() {
        val cancelled = ConsentApprovalRequest.wrap(ConsentSigningException.USER_CANCELLED)
        assertThat(cancelled.getCode(), Matchers.`is`("a0.sdk.consent_signing.user_cancelled"))
        assertThat(cancelled.getDescription(), Matchers.`is`(ConsentSigningException.USER_CANCELLED.message))

        val notRich = ConsentApprovalRequest.wrap(ConsentSigningException.NOT_A_RICH_CONSENT)
        assertThat(notRich.getCode(), Matchers.`is`("a0.sdk.consent_signing.not_a_rich_consent"))
    }

    @Test
    public fun `server and plain errors keep their codes`() {
        val server = MyAccountException(mapOf("title" to "Conflict", "detail" to "Already resolved"), 409)
        assertThat(server.getCode(), Matchers.`is`("Conflict"))
        assertThat(server.getDescription(), Matchers.`is`("Already resolved"))

        val plain = MyAccountException("Something failed")
        assertThat(plain.getCode(), Matchers.`is`(com.auth0.android.Auth0Exception.UNKNOWN_ERROR))
        assertThat(plain.consentSigningError, Matchers.nullValue())
    }
}
