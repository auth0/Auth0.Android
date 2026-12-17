package com.auth0.android.myaccount

import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.auth0.android.Auth0
import com.auth0.android.callback.Callback
import com.auth0.android.dpop.DPoPKeyStore
import com.auth0.android.dpop.DPoPUtil
import com.auth0.android.dpop.FakeECPrivateKey
import com.auth0.android.dpop.FakeECPublicKey
import com.auth0.android.myaccount.consent.ConsentFixtures
import com.auth0.android.myaccount.consent.ConsentKeyRegistry
import com.auth0.android.myaccount.consent.ConsentPromptSigner
import com.auth0.android.myaccount.consent.ConsentSigner
import com.auth0.android.myaccount.consent.ConsentSigningException
import com.auth0.android.myaccount.consent.ConsentSigningKey
import com.auth0.android.myaccount.consent.ConsentSigningProtection
import com.auth0.android.myaccount.consent.FakeConsentKeyStore
import com.auth0.android.request.internal.CommonThreadSwitcher
import com.auth0.android.request.internal.ThreadSwitcher
import com.auth0.android.result.ConsentDecision
import com.auth0.android.result.ConsentDecisionStatus
import com.auth0.android.result.ConsentSigningKeyInfo
import com.auth0.android.result.RegisteredConsentSigningKey
import com.auth0.android.util.MockMyAccountCallback
import com.auth0.android.util.MyAccountAPIMockServer
import com.auth0.android.util.SSLTestUtils.testClient
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.RecordedRequest
import org.hamcrest.MatcherAssert.assertThat
import org.hamcrest.Matchers
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLooper
import java.security.PublicKey
import java.util.Date

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
public class MyAccountAPIClientConsentsTest {

    private lateinit var mockAPI: MyAccountAPIMockServer
    private lateinit var client: MyAccountAPIClient
    private lateinit var context: Context
    private lateinit var keyStore: FakeConsentKeyStore
    private lateinit var activity: FragmentActivity
    private val originalKeyStore = ConsentSigningKey.defaultKeyStore
    private val accessToken = ConsentFixtures.accessToken(SUBJECT)

    @Before
    public fun setUp() {
        mockAPI = MyAccountAPIMockServer()
        context = RuntimeEnvironment.getApplication()
        keyStore = FakeConsentKeyStore()
        ConsentSigningKey.defaultKeyStore = keyStore
        activity = ConsentFixtures.activity()
        client = MyAccountAPIClient(auth0, accessToken)
    }

    @After
    public fun tearDown() {
        mockAPI.shutdown()
        ConsentSigningKey.defaultKeyStore = originalKeyStore
        Auth0.resetForTesting()
        context.getSharedPreferences(ConsentKeyRegistry.PREFERENCES_NAME, Context.MODE_PRIVATE)
            .edit().clear().commit()
    }

    // getConsents / getConsent

    @Test
    public fun `getConsents sends a GET and parses every consent`() {
        enqueue(200, """{"consents":[${ConsentFixtures.RICH_CONSENT_JSON},${ConsentFixtures.PLAIN_CONSENT_JSON}]}""")

        val consents = client.getConsents().execute()

        val request = mockAPI.takeRequest()
        assertThat(request.method, Matchers.`is`("GET"))
        assertThat(request.path, Matchers.`is`("/me/v1/consents"))
        assertThat(request.getHeader("Authorization"), Matchers.`is`("Bearer $accessToken"))
        assertThat(request.getHeader("Auth0-Client"), Matchers.notNullValue())
        assertThat(consents.map { it.id }, Matchers.`is`(listOf("cns_123", "cns_plain")))
        assertThat(consents[0].challenge, Matchers.`is`("challenge_xyz"))
        assertThat(consents[1].requestedDetails.authorizationDetails, Matchers.empty())
    }

    @Test
    public fun `getConsents returns an empty list`() {
        enqueue(200, """{"consents":[]}""")

        assertThat(client.getConsents().execute(), Matchers.empty())
    }

    @Test
    public fun `getConsent sends a GET for the consent and parses it`() {
        enqueue(200, ConsentFixtures.RICH_CONSENT_JSON)

        val consent = client.getConsent("cns_123").execute()

        assertThat(mockAPI.takeRequest().path, Matchers.`is`("/me/v1/consents/cns_123"))
        assertThat(consent.requestedDetails.bindingMessage, Matchers.`is`("ABC-123"))
    }

    @Test
    public fun `getConsent uses the DPoP scheme when enabled`() {
        val dPoPKeyStore = mock<DPoPKeyStore>()
        DPoPUtil.keyStore = dPoPKeyStore
        whenever(dPoPKeyStore.hasKeyPair()).thenReturn(true)
        whenever(dPoPKeyStore.getKeyPair()).thenReturn(Pair(FakeECPrivateKey(), FakeECPublicKey()))
        val mockContext = mock<Context>()
        whenever(mockContext.applicationContext).thenReturn(mockContext)
        enqueue(200, ConsentFixtures.RICH_CONSENT_JSON)

        MyAccountAPIClient(auth0, accessToken).useDPoP(mockContext).getConsent("cns_123").execute()

        val request = mockAPI.takeRequest()
        assertThat(request.getHeader("Authorization"), Matchers.`is`("DPoP $accessToken"))
        assertThat(request.getHeader("DPoP"), Matchers.notNullValue())
    }

    @Test
    public fun `getConsent surfaces 404 errors`() {
        enqueueError(404, "Not Found")

        val error = executeForError { client.getConsent("missing").execute() }

        assertThat(error.statusCode, Matchers.`is`(404))
        assertThat(error.consentSigningError, Matchers.nullValue())
    }

    @Test
    public fun `getConsents works through the callback and await`(): Unit = runTest {
        enqueue(200, """{"consents":[${ConsentFixtures.RICH_CONSENT_JSON}]}""")
        val callback = MockMyAccountCallback<List<com.auth0.android.result.Consent>>()
        client.getConsents().start(callback)
        awaitCallback(callback)
        assertThat(callback.getPayload()!!.size, Matchers.`is`(1))

        enqueue(200, """{"consents":[]}""")
        assertThat(client.getConsents().await(), Matchers.empty())
    }

    @Test
    public fun `getConsents surfaces errors through the callback`() {
        enqueueError(401, "Unauthorized")
        val callback = MockMyAccountCallback<List<com.auth0.android.result.Consent>>()

        client.getConsents().start(callback)

        awaitCallback(callback)
        assertThat(callback.getError()!!.statusCode, Matchers.`is`(401))
    }

    // approve / deny

    @Test
    public fun `unsigned approveConsent sends only the decision`() {
        enqueueDecision("approved")

        val decision = client.approveConsent(ConsentFixtures.consent(ConsentFixtures.PLAIN_CONSENT_JSON)).execute()

        val request = mockAPI.takeRequest()
        assertThat(request.method, Matchers.`is`("POST"))
        assertThat(request.path, Matchers.`is`("/me/v1/consents/cns_plain/decide"))
        assertThat(bodyOf(request), Matchers.`is`(mapOf<String, Any?>("decision" to "approve")))
        assertThat(decision, Matchers.`is`(ConsentDecision("cns_123", ConsentDecisionStatus.APPROVED)))
    }

    @Test
    public fun `unsigned approveConsent passes the challenge response through`() {
        enqueueDecision("approved")

        client.approveConsent(ConsentFixtures.consent(), "challenge.response.jwt").execute()

        assertThat(
            bodyOf(mockAPI.takeRequest()),
            Matchers.`is`(mapOf<String, Any?>("decision" to "approve", "challenge_response" to "challenge.response.jwt"))
        )
    }

    @Test
    public fun `denyConsent sends deny without a signature`() {
        enqueueDecision("denied")

        val decision = client.denyConsent("cns_123").execute()

        val request = mockAPI.takeRequest()
        assertThat(request.path, Matchers.`is`("/me/v1/consents/cns_123/decide"))
        assertThat(bodyOf(request), Matchers.`is`(mapOf<String, Any?>("decision" to "deny")))
        assertThat(decision.status, Matchers.`is`(ConsentDecisionStatus.DENIED))
    }

    @Test
    public fun `denyConsent passes the challenge response through`() {
        enqueueDecision("denied")

        client.denyConsent("cns_123", "cr").execute()

        assertThat(bodyOf(mockAPI.takeRequest())["challenge_response"], Matchers.`is`<Any>("cr"))
    }

    @Test
    public fun `an unknown decision status is UNKNOWN instead of null`() {
        enqueueDecision("expired")

        val decision = client.denyConsent("cns_123").execute()

        assertThat(decision.consentId, Matchers.`is`("cns_123"))
        assertThat(decision.status, Matchers.`is`(ConsentDecisionStatus.UNKNOWN))
    }

    @Test
    public fun `a missing decision status is UNKNOWN`() {
        enqueue(200, """{"consent_id":"cns_123"}""")

        assertThat(client.denyConsent("cns_123").execute().status, Matchers.`is`(ConsentDecisionStatus.UNKNOWN))
    }

    @Test
    public fun `a decision without consent_id fails to parse`() {
        enqueue(200, """{"status":"denied"}""")

        val error = executeForError { client.denyConsent("cns_123").execute() }

        assertThat(error.consentSigningError, Matchers.nullValue())
        assertThat(error.cause, Matchers.notNullValue())
    }

    @Test
    public fun `denyConsent surfaces 409 errors`() {
        enqueueError(409, "Conflict")

        val error = executeForError { client.denyConsent("cns_123").execute() }

        assertThat(error.statusCode, Matchers.`is`(409))
    }

    @Test
    public fun `signed approveConsent sends a JWS that verifies with the registered key`() {
        val key = registeredKey(ConsentSigningProtection.NONE)
        enqueueDecision("approved")

        client.approveConsent(ConsentFixtures.consent(), key, activity, "cr").execute()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.keys, Matchers.`is`(setOf("decision", "signature", "kid", "challenge_response")))
        assertThat(body["decision"], Matchers.`is`<Any>("approve"))
        assertThat(body["kid"], Matchers.`is`<Any>("csk_1"))
        assertThat(body["challenge_response"], Matchers.`is`<Any>("cr"))
        val jws = body["signature"] as String
        assertThat(ConsentFixtures.verifies(jws, publicKey()), Matchers.`is`(true))
        val payload = String(ConsentFixtures.base64UrlDecode(jws.split(".")[1]))
        assertThat(payload, Matchers.containsString(""""consent_id":"cns_123","created_at":"2026-12-01T10:00:00.123Z""""))
        assertThat(payload, Matchers.containsString(""""amount":2500,"rate":1.50,"memo":null"""))
    }

    @Test
    public fun `signed approveConsent works through the callback and await`(): Unit = runTest {
        val key = registeredKey(ConsentSigningProtection.NONE)
        enqueueDecision("approved")
        val callback = MockMyAccountCallback<ConsentDecision>()
        client.approveConsent(ConsentFixtures.consent(), key, activity).start(callback)
        awaitCallback(callback)
        assertThat(callback.getPayload()!!.status, Matchers.`is`(ConsentDecisionStatus.APPROVED))

        mockAPI.takeRequest()

        // runTest blocks the Robolectric main looper, so run main-thread work inline for await().
        CommonThreadSwitcher.getInstance().setDelegate(object : ThreadSwitcher {
            override fun mainThread(runnable: Runnable) = runnable.run()
            override fun backgroundThread(runnable: Runnable) = runnable.run()
        })
        try {
            enqueueDecision("approved")
            assertThat(
                client.approveConsent(ConsentFixtures.consent(), key, activity).await().status,
                Matchers.`is`(ConsentDecisionStatus.APPROVED)
            )
            assertThat(bodyOf(mockAPI.takeRequest()).containsKey("signature"), Matchers.`is`(true))
        } finally {
            CommonThreadSwitcher.getInstance().setDelegate(null)
        }
    }

    @Test
    public fun `signed approveConsent fails locally for a consent without authorization_details`() {
        val key = registeredKey(ConsentSigningProtection.NONE)

        val error = executeForError {
            client.approveConsent(ConsentFixtures.consent(ConsentFixtures.PLAIN_CONSENT_JSON), key, activity).execute()
        }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.NOT_A_RICH_CONSENT))
        assertThat(mockAPI.server.requestCount, Matchers.`is`(0))
    }

    @Test
    public fun `signed approveConsent fails locally for a key of another user`() {
        val key = registeredKey(ConsentSigningProtection.NONE)

        val error = executeForError {
            MyAccountAPIClient(auth0, ConsentFixtures.accessToken("auth0|other"))
                .approveConsent(ConsentFixtures.consent(), key, activity).execute()
        }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.KEY_BELONGS_TO_ANOTHER_USER))
        assertThat(mockAPI.server.requestCount, Matchers.`is`(0))
    }

    @Test
    public fun `signed approveConsent with a protected key requires start or await`() {
        val key = registeredKey(ConsentSigningProtection.BIOMETRIC)

        val error = executeForError {
            client.approveConsent(ConsentFixtures.consent(), key, activity).execute()
        }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.PROMPT_REQUIRES_ASYNC))
    }

    @Test
    public fun `signed approveConsent with a protected key signs through the prompt`() {
        val key = registeredKey(ConsentSigningProtection.BIOMETRIC)
        val promptSigner = mock<ConsentPromptSigner>()
        whenever(promptSigner.sign(any(), any(), any(), any(), any(), any())).doAnswer {
            it.getArgument<Callback<ByteArray, ConsentSigningException>>(5)
                .onFailure(ConsentSigningException.USER_CANCELLED)
            ({})
        }
        client.consentPromptSigner = promptSigner
        val callback = MockMyAccountCallback<ConsentDecision>()

        client.approveConsent(ConsentFixtures.consent(), key, activity).start(callback)

        awaitCallback(callback)
        assertThat(callback.getError()!!.consentSigningError, Matchers.`is`(ConsentSigningException.USER_CANCELLED))
        assertThat(mockAPI.server.requestCount, Matchers.`is`(0))
    }

    @Test
    public fun `approveConsent with an app signer sends its kid and signature`() {
        val keyPair = FakeConsentKeyStore.newKeyPair()
        val signer = object : ConsentSigner {
            override val kid: String = "csk_app"
            override fun sign(signingInput: ByteArray, callback: Callback<ByteArray, ConsentSigningException>) {
                val raw = java.security.Signature.getInstance("SHA256withECDSAinP1363Format").run {
                    initSign(keyPair.private)
                    update(signingInput)
                    sign()
                }
                callback.onSuccess(raw)
            }
        }
        enqueueDecision("approved")

        client.approveConsent(ConsentFixtures.consent(), signer).execute()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body["kid"], Matchers.`is`<Any>("csk_app"))
        assertThat(ConsentFixtures.verifies(body["signature"] as String, keyPair.public), Matchers.`is`(true))
    }

    @Test
    public fun `signed approveConsent surfaces 400 errors`() {
        val key = registeredKey(ConsentSigningProtection.NONE)
        enqueueError(400, "Bad Request")

        val error = executeForError { client.approveConsent(ConsentFixtures.consent(), key, activity).execute() }

        assertThat(error.statusCode, Matchers.`is`(400))
        assertThat(error.getDescription(), Matchers.`is`("detail for Bad Request"))
    }

    // register / list / get / delete keys

    @Test
    public fun `registerConsentSigningKey sends the JWK and saves the kid and user`() {
        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        enqueueRegisteredKey()

        val registered = client.registerConsentSigningKey(key, "Pixel 9", Date(1_800_000_000_123L)).execute()

        val request = mockAPI.takeRequest()
        assertThat(request.method, Matchers.`is`("POST"))
        assertThat(request.path, Matchers.`is`("/me/v1/consent-signing-keys"))
        val body = bodyOf(request)
        assertThat(body.keys, Matchers.`is`(setOf("jwk", "device_identifier", "expires_at")))
        assertThat(body["device_identifier"], Matchers.`is`<Any>("Pixel 9"))
        assertThat(body["expires_at"], Matchers.`is`<Any>("2027-01-15T08:00:00.123Z"))
        @Suppress("UNCHECKED_CAST")
        val jwk = body["jwk"] as Map<String, Any>
        assertThat(jwk.keys, Matchers.`is`(setOf("kty", "crv", "alg", "use", "x", "y")))
        assertThat(registered.kid, Matchers.`is`("csk_1"))
        assertThat(registered.jwk["kid"], Matchers.`is`("csk_1"))
        assertThat(key.kid, Matchers.`is`("csk_1"))
        assertThat(ConsentSigningKey.load("k")!!.kid, Matchers.`is`("csk_1"))
    }

    @Test
    public fun `registerConsentSigningKey omits expires_at by default`() {
        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        enqueueRegisteredKey()

        client.registerConsentSigningKey(key, "Pixel 9").execute()

        assertThat(bodyOf(mockAPI.takeRequest()).containsKey("expires_at"), Matchers.`is`(false))
    }

    @Test
    public fun `registerConsentSigningKey saves nothing when the server fails`() {
        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        enqueueError(422, "Unprocessable Entity")

        val error = executeForError { client.registerConsentSigningKey(key, "Pixel 9").execute() }

        assertThat(error.statusCode, Matchers.`is`(422))
        assertThat(key.kid, Matchers.nullValue())
    }

    @Test
    public fun `registerConsentSigningKey fails locally for a registered key`() {
        val key = registeredKey(ConsentSigningProtection.NONE)

        val error = executeForError { client.registerConsentSigningKey(key, "Pixel 9").execute() }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.KEY_ALREADY_REGISTERED))
        assertThat(mockAPI.server.requestCount, Matchers.`is`(0))
    }

    @Test
    public fun `a second registration of the same key while one is running sends nothing`() {
        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        key.beginRegistration() // a first registration is still in flight
        try {
            val error = executeForError { client.registerConsentSigningKey(key, "Pixel 9").execute() }

            assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.REGISTRATION_IN_PROGRESS))
            assertThat(error.getCode(), Matchers.`is`("a0.sdk.consent_signing.registration_in_progress"))
            assertThat(mockAPI.server.requestCount, Matchers.`is`(0))
        } finally {
            key.endRegistration()
        }
    }

    @Test
    public fun `a failed registration frees the key for a retry`() {
        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        enqueueError(429, "Too Many Requests")
        executeForError { client.registerConsentSigningKey(key, "Pixel 9").execute() }
        enqueueRegisteredKey()

        assertThat(client.registerConsentSigningKey(key, "Pixel 9").execute().kid, Matchers.`is`(key.kid))
    }

    @Test
    public fun `registerConsentSigningKey works through the callback and await`(): Unit = runTest {
        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        enqueueRegisteredKey()
        val callback = MockMyAccountCallback<RegisteredConsentSigningKey>()
        client.registerConsentSigningKey(key, "Pixel 9").start(callback)
        awaitCallback(callback)
        assertThat(callback.getPayload()!!.kid, Matchers.`is`("csk_1"))

        val failing = MockMyAccountCallback<RegisteredConsentSigningKey>()
        client.registerConsentSigningKey(key, "Pixel 9").start(failing)
        awaitCallback(failing)
        assertThat(failing.getError()!!.consentSigningError, Matchers.`is`(ConsentSigningException.KEY_ALREADY_REGISTERED))

        ConsentSigningKey.delete("k")
        val second = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        enqueueRegisteredKey()
        assertThat(client.registerConsentSigningKey(second, "Pixel 9").await().kid, Matchers.`is`("csk_1"))
        assertThat(second.kid, Matchers.`is`("csk_1"))
    }

    @Test
    public fun `registerConsentSigningKey fails instead of crashing when the response has no kid`() {
        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        val noKid = """{"jwk":{"kty":"EC"},"device_identifier":"Pixel 9","created_at":"a","expires_at":"b"}"""

        enqueue(201, noKid)
        val error = executeForError { client.registerConsentSigningKey(key, "Pixel 9").execute() }
        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.SIGNING_FAILED))
        assertThat(key.kid, Matchers.nullValue())

        enqueue(201, noKid)
        val callback = MockMyAccountCallback<RegisteredConsentSigningKey>()
        client.registerConsentSigningKey(key, "Pixel 9").start(callback)
        awaitCallback(callback)
        assertThat(callback.getError()!!.consentSigningError, Matchers.`is`(ConsentSigningException.SIGNING_FAILED))
        assertThat(key.kid, Matchers.nullValue())
    }

    @Test
    public fun `registerConsentSigningKey surfaces server errors through the callback`() {
        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        enqueueError(429, "Too Many Requests")
        val callback = MockMyAccountCallback<RegisteredConsentSigningKey>()

        client.registerConsentSigningKey(key, "Pixel 9").start(callback)

        awaitCallback(callback)
        assertThat(callback.getError()!!.statusCode, Matchers.`is`(429))
        assertThat(key.kid, Matchers.nullValue())
    }

    @Test
    public fun `getConsentSigningKeys parses the keys without a jwk`() {
        enqueue(200, """{"keys":[{"kid":"csk_1","device_identifier":"Pixel 9","created_at":"2026-12-01T00:00:00.000Z","expires_at":"2028-12-01T00:00:00.000Z"}]}""")

        val keys = client.getConsentSigningKeys().execute()

        assertThat(mockAPI.takeRequest().path, Matchers.`is`("/me/v1/consent-signing-keys"))
        assertThat(
            keys,
            Matchers.`is`(listOf(ConsentSigningKeyInfo("csk_1", "Pixel 9", "2026-12-01T00:00:00.000Z", "2028-12-01T00:00:00.000Z")))
        )
    }

    @Test
    public fun `getConsentSigningKeys surfaces 403 errors`() {
        enqueueError(403, "Forbidden")

        assertThat(executeForError { client.getConsentSigningKeys().execute() }.statusCode, Matchers.`is`(403))
    }

    @Test
    public fun `getConsentSigningKey sends a GET for the kid`() {
        enqueue(200, """{"kid":"csk_1","device_identifier":"Pixel 9","created_at":"a","expires_at":"b"}""")

        val key = client.getConsentSigningKey("csk_1").execute()

        assertThat(mockAPI.takeRequest().path, Matchers.`is`("/me/v1/consent-signing-keys/csk_1"))
        assertThat(key.deviceIdentifier, Matchers.`is`("Pixel 9"))
    }

    @Test
    public fun `getConsentSigningKey surfaces 404 errors`() {
        enqueueError(404, "Not Found")

        assertThat(executeForError { client.getConsentSigningKey("x").execute() }.statusCode, Matchers.`is`(404))
    }

    @Test
    public fun `deleteConsentSigningKey sends a DELETE and removes the local key after a 204`(): Unit = runTest {
        registeredKey(ConsentSigningProtection.NONE)
        mockAPI.server.enqueue(MockResponse().setResponseCode(204))

        client.deleteConsentSigningKey("csk_1").await()

        val request = mockAPI.takeRequest()
        assertThat(request.method, Matchers.`is`("DELETE"))
        assertThat(request.path, Matchers.`is`("/me/v1/consent-signing-keys/csk_1"))
        assertThat(request.getHeader("Authorization"), Matchers.`is`("Bearer $accessToken"))
        assertThat(keyStore.keys.isEmpty(), Matchers.`is`(true))
        assertThat(ConsentSigningKey.load("k"), Matchers.nullValue())
    }

    @Test
    public fun `deleteConsentSigningKey for another device's kid only changes the server`() {
        val key = registeredKey(ConsentSigningProtection.NONE)
        mockAPI.server.enqueue(MockResponse().setResponseCode(204))

        client.deleteConsentSigningKey("csk_other").addHeader("X-Test", "1").execute()

        assertThat(mockAPI.takeRequest().getHeader("X-Test"), Matchers.`is`("1"))
        assertThat(key.kid, Matchers.`is`("csk_1"))
        assertThat(keyStore.keys.size, Matchers.`is`(1))
    }

    @Test
    public fun `deleteConsentSigningKey keeps the local key when the server fails`() {
        val key = registeredKey(ConsentSigningProtection.NONE)
        enqueueError(401, "Unauthorized")
        val callback = MockMyAccountCallback<Void?>()

        client.deleteConsentSigningKey("csk_1").start(callback)

        awaitCallback(callback)
        assertThat(callback.getError()!!.statusCode, Matchers.`is`(401))
        assertThat(key.kid, Matchers.`is`("csk_1"))
        assertThat(keyStore.keys.size, Matchers.`is`(1))
    }

    @Test
    public fun `deleteConsentSigningKey surfaces server errors`() {
        enqueueError(400, "Bad Request")

        assertThat(executeForError { client.deleteConsentSigningKey("x").execute() }.statusCode, Matchers.`is`(400))
    }

    @Test
    public fun `deleteConsentSigningKey fails with SDK_NOT_INITIALIZED and sends nothing`() {
        Auth0.resetForTesting()

        val error = executeForError { client.deleteConsentSigningKey("csk_1").execute() }

        assertThat(error.consentSigningError, Matchers.`is`(ConsentSigningException.SDK_NOT_INITIALIZED))
        assertThat(mockAPI.server.requestCount, Matchers.`is`(0))
    }

    // helpers

    private fun registeredKey(protection: ConsentSigningProtection): ConsentSigningKey {
        val key = ConsentSigningKey.generate("k", protection)
        key.saveRegistration("csk_1", SUBJECT)
        return key
    }

    private fun publicKey(): PublicKey = keyStore.keys.values.single().public

    private fun enqueue(code: Int, json: String) {
        mockAPI.server.enqueue(mockAPI.responseWithJSON(json, code))
    }

    private fun enqueueError(code: Int, title: String) {
        enqueue(code, """{"type":"https://auth0.com/api-errors/A0E-$code","status":$code,"title":"$title","detail":"detail for $title"}""")
    }

    private fun enqueueDecision(status: String) {
        enqueue(200, """{"consent_id":"cns_123","status":"$status"}""")
    }

    private fun enqueueRegisteredKey() {
        enqueue(
            201,
            """{"kid":"csk_1","jwk":{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","x":"x","y":"y","kid":"csk_1"},
               "device_identifier":"Pixel 9","created_at":"2026-12-01T00:00:00.000Z","expires_at":"2028-12-01T00:00:00.000Z"}"""
        )
    }

    private fun bodyOf(request: RecordedRequest): Map<String, Any?> {
        val mapType = object : TypeToken<Map<String, Any?>>() {}.type
        return Gson().fromJson(request.body.readUtf8(), mapType)
    }

    private fun executeForError(block: () -> Unit): MyAccountException {
        try {
            block()
        } catch (e: MyAccountException) {
            return e
        }
        throw AssertionError("Expected a MyAccountException")
    }

    // The main looper can only be driven from the test thread, so poll here instead of Awaitility.
    private fun awaitCallback(callback: MockMyAccountCallback<*>) {
        val deadline = System.currentTimeMillis() + 5_000
        while (callback.getPayload() == null && callback.getError() == null) {
            if (System.currentTimeMillis() > deadline) {
                throw AssertionError("Callback was not invoked")
            }
            ShadowLooper.idleMainLooper()
            Thread.sleep(10)
        }
    }

    private val auth0: Auth0
        get() {
            val auth0 = Auth0.getInstance(context, CLIENT_ID, mockAPI.domain, mockAPI.domain)
            auth0.networkingClient = testClient
            return auth0
        }

    private companion object {
        private const val CLIENT_ID = "CLIENTID"
        private const val SUBJECT = "auth0|123"
    }
}
