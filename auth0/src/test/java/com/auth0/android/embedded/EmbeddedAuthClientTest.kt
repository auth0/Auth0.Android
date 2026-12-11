package com.auth0.android.embedded

import com.auth0.android.Auth0
import com.auth0.android.Auth0Exception
import com.auth0.android.embedded.authorize.CredentialRequirement
import com.auth0.android.embedded.authorize.EmbeddedCapability
import com.auth0.android.embedded.authorize.IdentifierType
import com.auth0.android.embedded.authorize.NextAction
import com.auth0.android.embedded.authorize.OtpChannel
import com.auth0.android.embedded.authorize.OtpType
import com.auth0.android.embedded.authorize.SignupPasswordComplexity
import com.auth0.android.embedded.authorize.TotpUri
import com.auth0.android.embedded.authorize.PhoneDeliveryMethod
import com.auth0.android.embedded.authorize.SignupIdentifier
import com.auth0.android.embedded.authorize.embeddedAuthErrorAdapter
import com.auth0.android.embedded.passkey.PasskeyAssertion
import com.auth0.android.embedded.passkey.PasskeyRegistration
import com.auth0.android.embedded.passkey.ResidentKey
import com.auth0.android.embedded.passkey.UserVerification
import com.auth0.android.util.AlgorithmHelper
import com.auth0.android.util.EmbeddedAuthMockServer
import com.auth0.android.util.SSLTestUtils.testClient
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.RecordedRequest
import org.hamcrest.MatcherAssert.assertThat
import org.hamcrest.Matchers.empty
import org.hamcrest.Matchers.not
import org.hamcrest.Matchers.hasItems
import org.hamcrest.Matchers.hasSize
import org.hamcrest.Matchers.instanceOf
import org.hamcrest.Matchers.`is`
import org.hamcrest.Matchers.notNullValue
import org.hamcrest.Matchers.nullValue
import org.json.JSONObject
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.doThrow
import org.mockito.kotlin.mock
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.StringReader
import org.hamcrest.Matchers.containsString
import java.security.MessageDigest
import java.util.Base64

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
public class EmbeddedAuthClientTest {

    private lateinit var mockAPI: EmbeddedAuthMockServer
    private lateinit var client: EmbeddedAuthClient

    private val auth0: Auth0
        get() {
            val auth0 = Auth0.getInstance(CLIENT_ID, mockAPI.domain, mockAPI.domain)
            auth0.networkingClient = testClient
            return auth0
        }

    @Before
    public fun setUp() {
        mockAPI = EmbeddedAuthMockServer()
        client = EmbeddedAuthClient(auth0)
    }

    @After
    public fun tearDown() {
        mockAPI.shutdown()
    }

    // ── Authorize — request shape ───────────────────────────────────────────────

    @Test
    public fun `authorize should POST the authorize endpoint with the default scope and no audience`() {
        mockAPI.willReturnJsonError()

        try {
            client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute()
        } catch (_: EmbeddedAuthException) {
        }

        val request = mockAPI.takeRequest()
        assertThat(request.method, `is`("POST"))
        assertThat(request.requestUrl?.encodedPath, `is`("/e/authorize"))
        val body = bodyOf(request)
        assertThat(body.getString("client_id"), `is`(CLIENT_ID))
        assertThat(body.getString("connection"), `is`(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION))
        assertThat(body.getString("scope"), `is`("openid profile email offline_access"))
        assertThat(body.has("audience"), `is`(false))
    }

    @Test
    public fun `authorize should send the given scope and audience`() {
        mockAPI.willReturnJsonError()

        try {
            client.authorize(
                connection = EmbeddedAuthMockServer.AUTHORIZE_CONNECTION,
                scope = "openid offline_access",
                audience = "https://api.example.com"
            ).execute()
        } catch (_: EmbeddedAuthException) {
        }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("scope"), `is`("openid offline_access"))
        assertThat(body.getString("audience"), `is`("https://api.example.com"))
    }

    @Test
    public fun `authorize should send the default capabilities`() {
        mockAPI.willReturnJsonError()

        try {
            client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute()
        } catch (_: EmbeddedAuthException) {
        }

        val capabilities = capabilitiesOf(bodyOf(mockAPI.takeRequest()))
        assertThat(
            capabilities,
            `is`(
                listOf(
                    "action:identify:email:v1",
                    "action:identify:phone:v1",
                    "action:identify:username:v1",
                    "action:challenge:email:v1",
                    "action:challenge:phone:v1",
                    "action:challenge:push:v1",
                    "action:verify:otp:v1",
                    "action:verify:password:v1",
                    "action:verify:oob:v1",
                    "action:verify:recovery-code:v1",
                    "action:confirm:recovery-code:v1",
                    "action:signup:v1",
                    "action:signup:confirm:v1",
                    "action:verify:passkey:v1",
                    "action:enroll:totp:v1",
                    "action:confirm:totp:v1",
                    "action:enroll:phone:v1",
                    "action:enroll:push:v1",
                    "action:enroll:recovery-code:v1"
                )
            )
        )
    }

    @Test
    public fun `authorize declares every enrollment capability by default`(): Unit = runTest {
        mockAPI.willReturnInsufficientAuthorization()

        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        val capabilities = capabilitiesOf(bodyOf(mockAPI.takeRequest()))
        assertThat(
            capabilities,
            hasItems(
                "action:enroll:totp:v1",
                "action:confirm:totp:v1",
                "action:enroll:phone:v1",
                "action:enroll:push:v1",
                "action:enroll:recovery-code:v1",
                "action:confirm:recovery-code:v1"
            )
        )
    }

    @Test
    public fun `authorize with custom capabilities sends no enrollment capability it wasn't given`(): Unit = runTest {
        mockAPI.willReturnInsufficientAuthorization()

        assertEmbeddedErrorSuspending {
            client.authorize(
                EmbeddedAuthMockServer.AUTHORIZE_CONNECTION,
                capabilities = setOf(EmbeddedCapability.IDENTIFY_EMAIL, EmbeddedCapability.CHALLENGE_EMAIL, EmbeddedCapability.VERIFY_OTP)
            ).await()
        }

        assertThat(capabilitiesOf(bodyOf(mockAPI.takeRequest())).none { it.startsWith("action:enroll:") }, `is`(true))
    }

    @Test
    public fun `authorize should send only the given capabilities`() {
        mockAPI.willReturnJsonError()

        try {
            client.authorize(
                connection = EmbeddedAuthMockServer.AUTHORIZE_CONNECTION,
                capabilities = setOf(EmbeddedCapability.IDENTIFY_EMAIL, EmbeddedCapability.VERIFY_OTP)
            ).execute()
        } catch (_: EmbeddedAuthException) {
        }

        val capabilities = capabilitiesOf(bodyOf(mockAPI.takeRequest()))
        assertThat(capabilities, `is`(listOf("action:identify:email:v1", "action:verify:otp:v1")))
    }

    // ── PKCE ─────────────────────────────────────────────────────────────────────

    @Test
    public fun `authorize sends an S256 PKCE code challenge`(): Unit = runTest {
        mockAPI.willReturnInsufficientAuthorization()

        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("code_challenge_method"), `is`("S256"))
        assertThat(PKCE_PATTERN.matches(body.getString("code_challenge")), `is`(true))
    }

    @Test
    public fun `the token exchange sends the verifier of the challenge sent at authorize`(): Unit = runTest {
        mockAPI.willReturnInsufficientAuthorization()
        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }
        val challenge = bodyOf(mockAPI.takeRequest()).getString("code_challenge")
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.verifyOtp("123456", OtpType.OOB).await()
        mockAPI.takeRequest()

        val verifier = bodyOf(mockAPI.takeRequest()).getString("code_verifier")
        assertThat(PKCE_PATTERN.matches(verifier), `is`(true))
        assertThat(s256(verifier), `is`(challenge))
    }

    @Test
    public fun `the verifier survives session rotations until the token exchange`(): Unit = runTest {
        mockAPI.willReturnInsufficientAuthorization()
        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }
        val challenge = bodyOf(mockAPI.takeRequest()).getString("code_challenge")
        mockAPI.willReturnInsufficientAuthorization(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION)
        assertEmbeddedErrorSuspending { client.identify("jane@example.com", IdentifierType.EMAIL).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.verifyOtp("123456", OtpType.OOB).await()
        mockAPI.takeRequest()

        assertThat(s256(bodyOf(mockAPI.takeRequest()).getString("code_verifier")), `is`(challenge))
    }

    @Test
    public fun `a new authorize uses a new challenge and the exchange uses its verifier`(): Unit = runTest {
        mockAPI.willReturnInsufficientAuthorization()
        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }
        val first = bodyOf(mockAPI.takeRequest()).getString("code_challenge")
        mockAPI.willReturnInsufficientAuthorization()
        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }
        val second = bodyOf(mockAPI.takeRequest()).getString("code_challenge")
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.verifyOtp("123456", OtpType.OOB).await()
        mockAPI.takeRequest()

        assertThat(second == first, `is`(false))
        assertThat(s256(bodyOf(mockAPI.takeRequest()).getString("code_verifier")), `is`(second))
    }

    @Test
    public fun `authorize fails without sending a request when the code challenge can't be created`(): Unit = runTest {
        val helper = mock<AlgorithmHelper> {
            on { generateCodeVerifier() } doReturn "verifier"
            on { generateCodeChallenge(any()) } doThrow IllegalStateException("no SHA-256")
        }
        val failing = EmbeddedAuthClient.create(auth0, helper)

        val error = assertEmbeddedErrorSuspending { failing.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        assertThat(error.error, `is`(EmbeddedAuthError.Unknown))
        assertThat(error.cause, instanceOf(IllegalStateException::class.java))
        assertThat(mockAPI.server.requestCount, `is`(0))
    }

    @Test
    public fun `authorize sends exactly the initial request fields`(): Unit = runTest {
        mockAPI.willReturnInsufficientAuthorization()

        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(
            body.keys().asSequence().toSet(),
            `is`(setOf("client_id", "connection", "scope", "capabilities", "code_challenge", "code_challenge_method"))
        )
    }

    @Test
    public fun `the token exchange sends exactly the authorization code grant fields`(): Unit = runTest {
        mockAPI.willReturnInsufficientAuthorization()
        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.verifyOtp("123456", OtpType.OOB).await()
        mockAPI.takeRequest()

        assertThat(
            bodyOf(mockAPI.takeRequest()).keys().asSequence().toSet(),
            `is`(setOf("client_id", "grant_type", "code", "code_verifier"))
        )
    }

    @Test
    public fun `only authorize carries PKCE parameters, not the later steps`(): Unit = runTest {
        mockAPI.willReturnInsufficientAuthorization()
        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnInsufficientAuthorization(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION)
        assertEmbeddedErrorSuspending { client.identify("jane@example.com", IdentifierType.EMAIL).await() }
        val identify = bodyOf(mockAPI.takeRequest())
        mockAPI.willReturnInsufficientAuthorization(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION)
        assertEmbeddedErrorSuspending { client.challengeEmail().await() }
        val challenge = bodyOf(mockAPI.takeRequest())
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.verifyOtp("123456", OtpType.OOB).await()
        val verify = bodyOf(mockAPI.takeRequest())

        for (body in listOf(identify, challenge, verify)) {
            assertThat(body.has("code_challenge"), `is`(false))
            assertThat(body.has("code_challenge_method"), `is`(false))
            assertThat(body.has("code_verifier"), `is`(false))
        }
    }

    @Test
    public fun `a rejected token exchange surfaces SessionExpired on invalid_grant`(): Unit = runTest {
        mockAPI.willReturnInsufficientAuthorization()
        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnInvalidGrant()

        val error = assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }

        assertThat(error.error, `is`(EmbeddedAuthError.SessionExpired))
    }

    @Test
    public fun `overlapping authorize calls keep the verifier and the session of the same response`(): Unit = runTest {
        val first = client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION)
        val second = client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION)
        mockAPI.willReturnInsufficientAuthorization(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION)
        assertEmbeddedErrorSuspending { second.await() }
        mockAPI.takeRequest()
        mockAPI.willReturnInsufficientAuthorization(EmbeddedAuthMockServer.AUTH_SESSION)
        assertEmbeddedErrorSuspending { first.await() }
        val firstChallenge = bodyOf(mockAPI.takeRequest()).getString("code_challenge")
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.verifyOtp("123456", OtpType.OOB).await()
        val verify = bodyOf(mockAPI.takeRequest())
        val exchange = bodyOf(mockAPI.takeRequest())

        assertThat(verify.getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
        assertThat(s256(exchange.getString("code_verifier")), `is`(firstChallenge))
    }

    @Test
    public fun `a failed challenge creation abandons the flow in progress`(): Unit = runTest {
        val helper = mock<AlgorithmHelper> {
            on { generateCodeVerifier() } doReturn "verifier"
            on { generateCodeChallenge(any()) } doReturn "challenge" doThrow IllegalStateException("no SHA-256")
        }
        val flaky = EmbeddedAuthClient.create(auth0, helper)
        mockAPI.willReturnInsufficientAuthorization()
        assertEmbeddedErrorSuspending { flaky.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }
        assertEmbeddedErrorSuspending { flaky.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        val error = assertEmbeddedErrorSuspending { flaky.identify("jane@example.com", IdentifierType.EMAIL).await() }

        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    // ── verifyOtp — token exchange ──────────────────────────────────────────────

    @Test
    public fun `verifyOtp should exchange the code and return credentials with an id token`() {
        mockAPI.willReturnInsufficientAuthorization()
        try {
            client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute()
        } catch (_: EmbeddedAuthException) {
        }
        mockAPI.takeRequest()

        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.verifyOtp("123456", OtpType.OOB).execute()

        assertThat(credentials.idToken, `is`(EmbeddedAuthMockServer.ID_TOKEN))
        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))

        mockAPI.takeRequest()
        val tokenRequest = mockAPI.takeRequest()
        assertThat(tokenRequest.requestUrl?.encodedPath, `is`("/oauth/token"))
        val tokenBody = bodyOf(tokenRequest)
        assertThat(tokenBody.getString("grant_type"), `is`("authorization_code"))
        assertThat(tokenBody.getString("code"), `is`(EmbeddedAuthMockServer.AUTHORIZATION_CODE))
    }

    @Test
    public fun `verifyOtp should surface a token response without an id token as an error`() {
        mockAPI.willReturnInsufficientAuthorization()
        try {
            client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute()
        } catch (_: EmbeddedAuthException) {
        }
        mockAPI.takeRequest()

        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokensWithoutIdToken()

        val error = assertEmbeddedError { client.verifyOtp("123456", OtpType.OOB).execute() }

        assertThat(error, `is`(notNullValue()))
    }

    // ── identify ────────────────────────────────────────────────────────────────

    @Test
    public fun `identify with email should fail with no_active_session when no flow is in progress`() {
        val error = assertEmbeddedError { client.identify("jane@example.com", IdentifierType.EMAIL).execute() }
        assertThat(error.code, `is`("no_active_session"))
        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `identify with email should POST the authorize endpoint with the correct action and email`() {
        establishSession()
        mockAPI.willReturnInsufficientAuthorization()

        try {
            client.identify("jane@example.com", IdentifierType.EMAIL).execute()
        } catch (_: EmbeddedAuthException) {
        }

        val request = mockAPI.takeRequest()
        val body = bodyOf(request)
        assertThat(request.requestUrl?.encodedPath, `is`("/e/authorize"))
        assertThat(body.getString("action"), `is`("action:identify:email:v1"))
        assertThat(body.getString("email"), `is`("jane@example.com"))
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
    }

    // ── challengeEmail ───────────────────────────────────────────────────────────

    @Test
    public fun `challengeEmail should fail with no_active_session when no flow is in progress`() {
        val error = assertEmbeddedError { client.challengeEmail().execute() }
        assertThat(error.code, `is`("no_active_session"))
        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `challengeEmail should POST the authorize endpoint with the correct action and default index`() {
        establishSession()
        mockAPI.willReturnInsufficientAuthorization()

        try {
            client.challengeEmail().execute()
        } catch (_: EmbeddedAuthException) {
        }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("action"), `is`("action:challenge:email:v1"))
        assertThat(body.getInt("index"), `is`(0))
    }

    @Test
    public fun `challengeEmail should POST the given index`() {
        establishSession()
        mockAPI.willReturnInsufficientAuthorization()

        try {
            client.challengeEmail(index = 2).execute()
        } catch (_: EmbeddedAuthException) {
        }

        assertThat(bodyOf(mockAPI.takeRequest()).getInt("index"), `is`(2))
    }

    // ── verifyOtp — no session ───────────────────────────────────────────────────

    @Test
    public fun `verifyOtp should fail with no_active_session when no flow is in progress`() {
        val error = assertEmbeddedError { client.verifyOtp("123456").execute() }
        assertThat(error.code, `is`("no_active_session"))
        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `verifyOtp should POST the correct action, otp, and type`() {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.verifyOtp("654321", OtpType.TOTP).execute()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("action"), `is`("action:verify:otp:v1"))
        assertThat(body.getString("otp"), `is`("654321"))
        assertThat(body.getString("type"), `is`("totp"))
    }

    // ── identify(USERNAME) / verifyPassword ─────────────────────────────────────

    @Test
    public fun `identify with USERNAME should POST the correct action and username`() {
        establishSession()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_PASSWORD)

        val error = assertEmbeddedError { client.identify("jane", IdentifierType.USERNAME).execute() }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("action"), `is`("action:identify:username:v1"))
        assertThat(body.getString("username"), `is`("jane"))
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
        assertThat(error.nextActions[0], `is`(NextAction.VerifyPassword))
    }

    @Test
    public fun `identify await with USERNAME surfaces an invalid username as InvalidRequest and clears the session`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnInvalidUsernameFormat()

        val error = assertEmbeddedErrorSuspending { client.identify("jane", IdentifierType.USERNAME).await() }

        assertThat(error.error, `is`(EmbeddedAuthError.InvalidRequest))
        assertThat(error.statusCode, `is`(400))
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.identify("jane", IdentifierType.USERNAME).await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `authorize await surfaces NoNextSteps as a terminal error and leaves no session`(): Unit = runTest {
        mockAPI.willReturnNoNextSteps()

        val error = assertEmbeddedErrorSuspending {
            client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await()
        }

        assertThat(error.error, `is`(EmbeddedAuthError.NoNextSteps))
        assertThat(error.statusCode, `is`(403))
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.identify("jane", IdentifierType.USERNAME).await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `authorize continuation surfaces IdentifyUsername next action`() {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_IDENTIFY_USERNAME)

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.nextActions[0], `is`(NextAction.IdentifyUsername))
    }

    @Test
    public fun `verifyPassword should fail with no_active_session when no flow is in progress`() {
        val error = assertEmbeddedError { client.verifyPassword("secret").execute() }
        assertThat(error.code, `is`("no_active_session"))
        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `verifyPassword should POST the correct action and password and return credentials`() {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.verifyPassword("secret").execute()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("action"), `is`("action:verify:password:v1"))
        assertThat(body.getString("password"), `is`("secret"))
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
        assertThat(body.getString("client_id"), `is`(CLIENT_ID))
        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
        assertThat(bodyOf(mockAPI.takeRequest()).getString("code"), `is`(EmbeddedAuthMockServer.AUTHORIZATION_CODE))
    }

    @Test
    public fun `verifyPassword surfaces an MFA continuation and rotates the session`() {
        establishSession()
        mockAPI.willReturnContinuationWith(
            EmbeddedAuthMockServer.NEXT_CHALLENGE_PHONE,
            authSession = EmbeddedAuthMockServer.ROTATED_AUTH_SESSION
        )

        val error = assertEmbeddedError { client.verifyPassword("secret").execute() }
        mockAPI.takeRequest()

        assertThat(error.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        assertThat(error.nextActions[0], instanceOf(NextAction.ChallengePhone::class.java))

        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_SMS)
        assertEmbeddedError { client.challengePhone().execute() }
        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `verifyPassword flags a wrong password as recoverable and keeps the session`() {
        establishSession()
        mockAPI.willReturnInvalidPassword()

        val error = assertEmbeddedError { client.verifyPassword("wrong").execute() }
        mockAPI.takeRequest()

        val reason = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(reason.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_IDENTIFIER_OR_PASSWORD))
        assertThat(error.nextActions[0], `is`(NextAction.VerifyPassword))

        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.verifyPassword("right").execute()
        val retry = bodyOf(mockAPI.takeRequest())
        assertThat(retry.getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `verifyPassword await surfaces a breached password as PasswordLeaked and clears the session`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnPasswordLeaked()

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("leaked").await() }

        assertThat(error.error, `is`(EmbeddedAuthError.PasswordLeaked))
        assertThat(error.statusCode, `is`(403))
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.verifyPassword("secret").await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `verifyPassword await surfaces NoNextSteps as a terminal error and clears the session`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnNoNextSteps()

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("secret").await() }

        assertThat(error.error, `is`(EmbeddedAuthError.NoNextSteps))
        assertThat(error.statusCode, `is`(403))
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.verifyPassword("secret").await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `verifyPassword await clears the session when the token exchange fails`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokensWithoutIdToken()
        assertEmbeddedErrorSuspending { client.verifyPassword("secret").await() }
        mockAPI.takeRequest()
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.verifyPassword("secret").await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `verifyPassword await should return credentials`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.verifyPassword("secret").await()

        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
    }

    @Test
    public fun `adapter maps insufficient_authorization + invalid_identifier_or_password to reason INVALID_IDENTIFIER_OR_PASSWORD`() {
        val json = """{"error":"insufficient_authorization","error_description":"invalid_identifier_or_password","auth_session":"s","next":[${EmbeddedAuthMockServer.NEXT_VERIFY_PASSWORD}]}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        val error = ex.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_IDENTIFIER_OR_PASSWORD))
    }

    // ── Continuation / typed-error mapping ──────────────────────────────────────

    @Test
    public fun `authorize continuation surfaces InsufficientAuthorization and populates nextActions`() {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL)

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        assertThat(error.nextActions, hasSize(1))
        assertThat(error.nextActions[0], instanceOf(NextAction.IdentifyEmail::class.java))
    }

    @Test
    public fun `authorize continuation surfaces IdentifyPhone next action`() {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_IDENTIFY_PHONE)

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.nextActions[0], instanceOf(NextAction.IdentifyPhone::class.java))
    }

    @Test
    public fun `authorize continuation surfaces ChallengeEmail with index and identifier`() {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CHALLENGE_EMAIL)

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        val action = error.nextActions[0] as NextAction.ChallengeEmail
        assertThat(action.index, `is`(1))
        assertThat(action.identifier, `is`(EmbeddedAuthMockServer.IDENTIFIER))
    }

    @Test
    public fun `authorize continuation surfaces VerifyOtp with channel and identifier`() {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP)

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        val action = error.nextActions[0] as NextAction.VerifyOtp
        assertThat(action.channel, `is`(OtpChannel.EMAIL))
        assertThat(action.identifier, `is`(EmbeddedAuthMockServer.IDENTIFIER))
    }

    @Test
    public fun `authorize continuation drops a VerifyOtp action with an unrecognised channel`() {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_UNKNOWN_CHANNEL)

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.nextActions, `is`(empty()))
    }

    @Test
    public fun `authorize continuation drops a VerifyOtp action without a channel`() {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_NO_CHANNEL)

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.nextActions, `is`(empty()))
    }

    @Test
    public fun `authorize continuation drops a ChallengeEmail action without an identifier`() {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CHALLENGE_EMAIL_NO_IDENTIFIER)

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.nextActions, `is`(empty()))
    }

    @Test
    public fun `authorize continuation drops a ChallengeEmail action without an index`() {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CHALLENGE_EMAIL_NO_INDEX)

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.nextActions, `is`(empty()))
    }

    @Test
    public fun `authorize continuation maps the OTP channel case insensitively`() {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_MIXED_CASE_CHANNEL)

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        val action = error.nextActions[0] as NextAction.VerifyOtp
        assertThat(action.channel, `is`(OtpChannel.SMS))
    }

    @Test
    public fun `authorize continuation surfaces Unknown next action for unrecognised actions`() {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_UNKNOWN)

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        val action = error.nextActions[0] as NextAction.Unknown
        assertThat(action.rawAction, `is`("action:future:unknown:v1"))
    }

    @Test
    public fun `authorize continuation can carry multiple next actions`() {
        mockAPI.willReturnContinuationWith(
            EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL,
            EmbeddedAuthMockServer.NEXT_IDENTIFY_PHONE,
        )

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.nextActions, hasSize(2))
        assertThat(error.nextActions[0], instanceOf(NextAction.IdentifyEmail::class.java))
        assertThat(error.nextActions[1], instanceOf(NextAction.IdentifyPhone::class.java))
    }

    @Test
    public fun `continuation can offer an MFA fork of phone, push, and recovery-code at once`() {
        mockAPI.willReturnContinuationWith(
            EmbeddedAuthMockServer.NEXT_CHALLENGE_PHONE,
            EmbeddedAuthMockServer.NEXT_CHALLENGE_PUSH,
            EmbeddedAuthMockServer.NEXT_VERIFY_RECOVERY_CODE,
        )

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.nextActions, hasSize(3))
        assertThat(error.nextActions[0], instanceOf(NextAction.ChallengePhone::class.java))
        assertThat(error.nextActions[1], instanceOf(NextAction.ChallengePush::class.java))
        assertThat(error.nextActions[2], instanceOf(NextAction.VerifyRecoveryCode::class.java))
    }

    @Test
    public fun `authorize surfaces AccessDenied as a terminal error with no next actions`() {
        mockAPI.willReturnAccessDenied()

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.error, `is`(EmbeddedAuthError.AccessDenied))
    }

    @Test
    public fun `authorize surfaces TooManyAttempts as a terminal error`() {
        mockAPI.willReturnTooManyAttempts()

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.error, `is`(EmbeddedAuthError.TooManyAttempts))
        assertThat(error.statusCode, `is`(429))
    }

    @Test
    public fun `authorize surfaces TooManyLogins as a terminal error`() {
        mockAPI.willReturnTooManyLogins()

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.error, `is`(EmbeddedAuthError.TooManyLogins))
        assertThat(error.statusCode, `is`(429))
    }

    @Test
    public fun `authorize surfaces IpBlocked as a terminal error`() {
        mockAPI.willReturnIpBlocked()

        val error = assertEmbeddedError { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() }

        assertThat(error.error, `is`(EmbeddedAuthError.IpBlocked))
        assertThat(error.statusCode, `is`(429))
    }

    @Test
    public fun `verifyOtp flags a wrong code as recoverable with retry actions`() {
        establishSession()
        mockAPI.willReturnInvalidCode()

        val error = assertEmbeddedError { client.verifyOtp("000000").execute() }

        assertThat(error.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        assertThat(error.nextActions, `is`(not(empty())))
    }

    @Test
    public fun `verifyOtp flags too many wrong OTP attempts as TooManyWrongOtpAttempts`() {
        establishSession()
        mockAPI.willReturnTooManyWrongOtpAttempts()

        val error = assertEmbeddedError { client.verifyOtp("000000").execute() }

        assertThat(error.error, `is`(EmbeddedAuthError.TooManyWrongOtpAttempts))
    }

    @Test
    public fun `verifyOtp flags an expired challenge as ChallengeExpired`() {
        establishSession()
        mockAPI.willReturnChallengeExpired()

        val error = assertEmbeddedError { client.verifyOtp("000000").execute() }

        assertThat(error.error, `is`(EmbeddedAuthError.ChallengeExpired))
    }

    @Test
    public fun `authorize surfaces SessionExpired when the continuation returns invalid_grant`() {
        mockAPI.willReturnInsufficientAuthorization()
        try { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() } catch (_: EmbeddedAuthException) {}
        mockAPI.takeRequest()

        mockAPI.willReturnInvalidGrant()

        val error = assertEmbeddedError { client.challengeEmail().execute() }

        assertThat(error.error, `is`(EmbeddedAuthError.SessionExpired))
        assertThat(error.code, `is`("invalid_grant"))
    }

    @Test
    public fun `identify with email continuation surfaces InsufficientAuthorization and populates nextActions`() {
        establishSession()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CHALLENGE_EMAIL)

        val error = assertEmbeddedError { client.identify("jane@example.com", IdentifierType.EMAIL).execute() }

        assertThat(error.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        assertThat(error.nextActions[0], instanceOf(NextAction.ChallengeEmail::class.java))
    }

    @Test
    public fun `identify with email surfaces a terminal error`() {
        establishSession()
        mockAPI.willReturnAccessDenied()

        val error = assertEmbeddedError { client.identify("jane@example.com", IdentifierType.EMAIL).execute() }

        assertThat(error.error, `is`(EmbeddedAuthError.AccessDenied))
    }

    @Test
    public fun `challengeEmail continuation surfaces InsufficientAuthorization and populates nextActions`() {
        establishSession()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP)

        val error = assertEmbeddedError { client.challengeEmail().execute() }

        assertThat(error.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        assertThat(error.nextActions[0], instanceOf(NextAction.VerifyOtp::class.java))
    }

    @Test
    public fun `challengeEmail surfaces a terminal error`() {
        establishSession()
        mockAPI.willReturnTooManyAttempts()

        val error = assertEmbeddedError { client.challengeEmail().execute() }

        assertThat(error.error, `is`(EmbeddedAuthError.TooManyAttempts))
    }

    @Test
    public fun `verifyOtp surfaces a continuation when the server requires further steps`() {
        establishSession()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP)

        val error = assertEmbeddedError { client.verifyOtp("123456").execute() }

        assertThat(error.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        assertThat(error.nextActions[0], instanceOf(NextAction.VerifyOtp::class.java))
    }

    @Test
    public fun `verifyOtp surfaces a terminal error`() {
        establishSession()
        mockAPI.willReturnTooManyAttempts()

        val error = assertEmbeddedError { client.verifyOtp("123456").execute() }

        assertThat(error.error, `is`(EmbeddedAuthError.TooManyAttempts))
    }

    // ── Session-management behaviour ─────────────────────────────────────────────

    @Test
    public fun `the auth_session is rotated between steps`() {
        mockAPI.willReturnInsufficientAuthorization(EmbeddedAuthMockServer.AUTH_SESSION)
        try { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() } catch (_: EmbeddedAuthException) {}
        mockAPI.takeRequest()

        mockAPI.willReturnInsufficientAuthorization(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION)
        try { client.identify("jane@example.com", IdentifierType.EMAIL).execute() } catch (_: EmbeddedAuthException) {}
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))

        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.verifyOtp("123456").execute()
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `the session is cleared after a successful token exchange`() {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.verifyOtp("123456").execute()
        mockAPI.takeRequest()
        mockAPI.takeRequest()

        val error = assertEmbeddedError { client.verifyOtp("999999").execute() }
        assertThat(error.code, `is`("no_active_session"))
    }

    @Test
    public fun `a failed token exchange clears the session`() {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokensWithoutIdToken()
        assertEmbeddedError { client.verifyOtp("123456").execute() }
        mockAPI.takeRequest()
        mockAPI.takeRequest()

        val followOn = assertEmbeddedError { client.verifyOtp("123456").execute() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `calling authorize again resets an in-progress flow`() {
        establishSession()

        mockAPI.willReturnInsufficientAuthorization(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION)
        try { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() } catch (_: EmbeddedAuthException) {}
        mockAPI.takeRequest()

        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.verifyOtp("123456").execute()
        assertThat(
            bodyOf(mockAPI.takeRequest()).getString("auth_session"),
            `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION)
        )
    }

    @Test
    public fun `a 5xx server error leaves the session intact for retry`() {
        establishSession()

        mockAPI.willReturnPlainTextError()
        assertEmbeddedError { client.challengeEmail().execute() }
        mockAPI.takeRequest()

        mockAPI.willReturnPlainTextError()
        val retry = assertEmbeddedError { client.challengeEmail().execute() }
        assertThat(retry.code, not(`is`("no_active_session")))
    }

    @Test
    public fun `a network error leaves the session intact for retry`() {
        establishSession()
        mockAPI.shutdown()

        val error = assertEmbeddedError { client.challengeEmail().execute() }
        assertThat(error.error, `is`(EmbeddedAuthError.Network))

        val retry = assertEmbeddedError { client.challengeEmail().execute() }
        assertThat(retry.error, `is`(EmbeddedAuthError.Network))
        assertThat(retry.code, not(`is`("no_active_session")))
    }

    @Test
    public fun `a terminal access_denied clears the session`() {
        establishSession()

        mockAPI.willReturnAccessDenied()
        assertEmbeddedError { client.challengeEmail().execute() }
        mockAPI.takeRequest()

        val error = assertEmbeddedError { client.challengeEmail().execute() }
        assertThat(error.code, `is`("no_active_session"))
    }

    @Test
    public fun `a terminal rate-limit error clears the session`() {
        establishSession()

        mockAPI.willReturnTooManyAttempts()
        assertEmbeddedError { client.challengeEmail().execute() }
        mockAPI.takeRequest()

        val error = assertEmbeddedError { client.challengeEmail().execute() }
        assertThat(error.code, `is`("no_active_session"))
    }

    @Test
    public fun `a SessionExpired error clears the session`() {
        establishSession()

        mockAPI.willReturnInvalidGrant()
        assertEmbeddedError { client.challengeEmail().execute() }
        mockAPI.takeRequest()

        val error = assertEmbeddedError { client.challengeEmail().execute() }
        assertThat(error.code, `is`("no_active_session"))
    }

    // ── await() (coroutine) paths ──────────────────────────────────────────────

    @Test
    public fun `authorize await surfaces a continuation through the coroutine path`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL)

        val error = assertEmbeddedErrorSuspending {
            client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await()
        }

        assertThat(error.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        assertThat(error.nextActions[0], instanceOf(NextAction.IdentifyEmail::class.java))
    }

    @Test
    public fun `identify with email await POSTs the correct action and surfaces a continuation`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CHALLENGE_EMAIL)

        val error = assertEmbeddedErrorSuspending { client.identify("jane@example.com", IdentifierType.EMAIL).await() }

        assertThat(error.nextActions[0], instanceOf(NextAction.ChallengeEmail::class.java))
        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("action"), `is`("action:identify:email:v1"))
        assertThat(body.getString("email"), `is`("jane@example.com"))
    }

    @Test
    public fun `challengeEmail await surfaces a terminal error and clears the session`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAccessDenied()

        val error = assertEmbeddedErrorSuspending { client.challengeEmail().await() }
        assertThat(error.error, `is`(EmbeddedAuthError.AccessDenied))
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.challengeEmail().await() }
        assertThat(followOn.code, `is`("no_active_session"))
    }

    @Test
    public fun `verifyOtp await exchanges the code and returns credentials`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.verifyOtp("123456", OtpType.OOB).await()

        assertThat(credentials.idToken, `is`(EmbeddedAuthMockServer.ID_TOKEN))
        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))

        val followOn = assertEmbeddedErrorSuspending { client.verifyOtp("999999").await() }
        assertThat(followOn.code, `is`("no_active_session"))
    }

    @Test
    public fun `verifyOtp await clears the session when the token exchange fails`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokensWithoutIdToken()

        assertEmbeddedErrorSuspending { client.verifyOtp("123456").await() }
        mockAPI.takeRequest()
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.verifyOtp("123456").await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    // ── Adapter mapping unit tests (§5 of EmbeddedAuthError spec) ─────────────

    @Test
    public fun `adapter maps insufficient_authorization to InsufficientAuthorization`() {
        val json = """{"error":"insufficient_authorization","error_description":"continue","auth_session":"s","next":[${EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL}]}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        val error = ex.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(error.nextActions, hasSize(1))
        assertThat(error.nextActions[0], instanceOf(NextAction.IdentifyEmail::class.java))
        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.NONE))
    }

    @Test
    public fun `adapter maps insufficient_authorization + invalid_code to reason INVALID_CODE`() {
        val json = """{"error":"insufficient_authorization","error_description":"invalid_code","auth_session":"s","next":[${EmbeddedAuthMockServer.NEXT_VERIFY_OTP}]}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        val error = ex.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_CODE))
    }

    @Test
    public fun `adapter maps insufficient_authorization + invalid_identifier_or_code to reason INVALID_IDENTIFIER_OR_CODE`() {
        val json = """{"error":"insufficient_authorization","error_description":"invalid_identifier_or_code","auth_session":"s","next":[${EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL}]}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        val error = ex.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_IDENTIFIER_OR_CODE))
    }

    @Test
    public fun `adapter maps insufficient_authorization without a known description to reason NONE`() {
        val json = """{"error":"insufficient_authorization","auth_session":"s","next":[${EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL}]}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        val error = ex.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.NONE))
    }

    @Test
    public fun `adapter maps invalid_phone to INVALID_PHONE`() {
        val json = """{"error":"insufficient_authorization","error_description":"invalid_phone","auth_session":"s","next":[${EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL}]}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        val error = ex.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PHONE))
    }

    @Test
    public fun `adapter maps enrollment_expired to ENROLLMENT_EXPIRED`() {
        val json = """{"error":"insufficient_authorization","error_description":"enrollment_expired","auth_session":"s","next":[${EmbeddedAuthMockServer.NEXT_ENROLL_PUSH}]}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        val error = ex.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.ENROLLMENT_EXPIRED))
    }

    @Test
    public fun `adapter maps a recoverable too_many_requests to TOO_MANY_REQUESTS`() {
        val json = """{"error":"insufficient_authorization","error_description":"too_many_requests","auth_session":"s","next":[${EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL}]}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        val error = ex.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.TOO_MANY_REQUESTS))
    }

    @Test
    public fun `adapter maps insufficient_authorization + unknown_error to reason NONE`() {
        val json = """{"error":"insufficient_authorization","error_description":"unknown_error","auth_session":"s","next":[${EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL}]}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        val error = ex.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.NONE))
    }

    @Test
    public fun `adapter maps access_denied + too_many_authenticators to TooManyAuthenticators`() {
        val json = """{"error":"access_denied","error_description":"too_many_authenticators"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.TooManyAuthenticators))
        assertThat(ex.description, `is`("too_many_authenticators"))
    }

    @Test
    public fun `adapter maps access_denied + too_many_wrong_otp_attempts to TooManyWrongOtpAttempts`() {
        val json = """{"error":"access_denied","error_description":"too_many_wrong_otp_attempts"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.TooManyWrongOtpAttempts))
    }

    @Test
    public fun `adapter maps access_denied + challenge_expired to ChallengeExpired`() {
        val json = """{"error":"access_denied","error_description":"challenge_expired"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.ChallengeExpired))
    }

    @Test
    public fun `adapter maps access_denied with any other description to AccessDenied`() {
        val json = """{"error":"access_denied","error_description":"Access denied."}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.AccessDenied))
    }

    @Test
    public fun `adapter maps 429 too_many_requests + too_many_attempts to TooManyAttempts`() {
        val json = """{"error":"too_many_requests","error_description":"too_many_attempts"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(429, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.TooManyAttempts))
    }

    @Test
    public fun `adapter maps 429 too_many_requests + too_many_logins to TooManyLogins`() {
        val json = """{"error":"too_many_requests","error_description":"too_many_logins"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(429, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.TooManyLogins))
    }

    @Test
    public fun `adapter maps 429 too_many_requests + ip_blocked to IpBlocked`() {
        val json = """{"error":"too_many_requests","error_description":"ip_blocked"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(429, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.IpBlocked))
    }

    @Test
    public fun `adapter maps invalid_grant to SessionExpired`() {
        val json = """{"error":"invalid_grant","error_description":"The auth_session has expired."}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(400, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.SessionExpired))
    }

    @Test
    public fun `adapter maps invalid_request to InvalidRequest`() {
        val json = """{"error":"invalid_request","error_description":"Bad request."}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(400, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.InvalidRequest))
    }

    @Test
    public fun `adapter maps server_error to Unknown`() {
        val json = """{"error":"server_error","error_description":"Unexpected error."}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(500, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.Unknown))
    }

    @Test
    public fun `adapter maps blank body to Unknown`() {
        val ex = embeddedAuthErrorAdapter().fromRawResponse(404, "", emptyMap())
        assertThat(ex.error, `is`(EmbeddedAuthError.Unknown))
        assertThat(ex.code, `is`(Auth0Exception.EMPTY_BODY_ERROR))
    }

    @Test
    public fun `adapter maps non-JSON body to Unknown`() {
        val ex = embeddedAuthErrorAdapter().fromRawResponse(500, "Internal Server Error", emptyMap())
        assertThat(ex.error, `is`(EmbeddedAuthError.Unknown))
        assertThat(ex.code, `is`(Auth0Exception.NON_JSON_ERROR))
    }

    @Test
    public fun `adapter maps network exception to Network`() {
        val ex = embeddedAuthErrorAdapter().fromException(java.net.UnknownHostException("host not found"))
        assertThat(ex.error, `is`(EmbeddedAuthError.Network))
    }

    @Test
    public fun `adapter maps non-network exception to Unknown`() {
        val ex = embeddedAuthErrorAdapter().fromException(RuntimeException("unexpected"))
        assertThat(ex.error, `is`(EmbeddedAuthError.Unknown))
    }

    // ── Adapter MFA error mappings ──────────────────────────────────────────────

    @Test
    public fun `adapter maps authorization_rejected to AuthorizationRejected`() {
        val json = """{"error":"access_denied","error_description":"authorization_rejected"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.AuthorizationRejected))
    }

    @Test
    public fun `adapter maps no_eligible_factors to NoEligibleFactors`() {
        val json = """{"error":"access_denied","error_description":"no_eligible_factors"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.NoEligibleFactors))
    }

    @Test
    public fun `adapter maps consent_required to ConsentRequired`() {
        val json = """{"error":"access_denied","error_description":"consent_required"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.ConsentRequired))
    }

    @Test
    public fun `adapter maps password_leaked to PasswordLeaked`() {
        val json = """{"error":"access_denied","error_description":"password_leaked"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.PasswordLeaked))
    }

    @Test
    public fun `adapter maps no_next_steps to NoNextSteps`() {
        val json = """{"error":"access_denied","error_description":"no_next_steps"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        assertThat(ex.error, `is`(EmbeddedAuthError.NoNextSteps))
    }


    @Test
    public fun `adapter maps authorization_pending reason to InsufficientAuthorization with AUTHORIZATION_PENDING reason`() {
        val json = """{"error":"insufficient_authorization","error_description":"authorization_pending","auth_session":"test_session"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        assertThat(ex.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        val insuff = ex.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(insuff.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.AUTHORIZATION_PENDING))
    }

    @Test
    public fun `adapter maps slow_down reason to InsufficientAuthorization with SLOW_DOWN reason`() {
        val json = """{"error":"insufficient_authorization","error_description":"slow_down","auth_session":"test_session"}"""
        val ex = embeddedAuthErrorAdapter().fromJsonResponse(403, StringReader(json))
        assertThat(ex.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        val insuff = ex.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(insuff.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.SLOW_DOWN))
    }

    // ── identify(PHONE) ─────────────────────────────────────────────────────────

    @Test
    public fun `identify with phone should fail with no_active_session when no flow is in progress`() {
        val error = assertEmbeddedError { client.identify("+1234567890", IdentifierType.PHONE).execute() }
        assertThat(error.code, `is`("no_active_session"))
        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `identify with phone should POST the authorize endpoint with the correct action and phone`() {
        establishSession()
        mockAPI.willReturnInsufficientAuthorization()

        try {
            client.identify("+1234567890", IdentifierType.PHONE).execute()
        } catch (_: EmbeddedAuthException) {
        }

        val request = mockAPI.takeRequest()
        val body = bodyOf(request)
        assertThat(request.requestUrl?.encodedPath, `is`("/e/authorize"))
        assertThat(body.getString("action"), `is`("action:identify:phone:v1"))
        assertThat(body.getString("phone"), `is`("+1234567890"))
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
    }

    @Test
    public fun `identify with phone surfaces ChallengePhone next action`() {
        establishSession()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CHALLENGE_PHONE)

        val error = assertEmbeddedError { client.identify("+1234567890", IdentifierType.PHONE).execute() }

        assertThat(error.nextActions, hasSize(1))
        val action = error.nextActions[0] as NextAction.ChallengePhone
        assertThat(action.index, `is`(0))
        assertThat(action.identifier, `is`("+1234567890"))
        assertThat(action.deliveryMethods, hasSize(2))
    }

    // ── challengePhone ──────────────────────────────────────────────────────────

    @Test
    public fun `challengePhone should fail with no_active_session when no flow is in progress`() {
        val error = assertEmbeddedError { client.challengePhone().execute() }
        assertThat(error.code, `is`("no_active_session"))
        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `challengePhone should POST the authorize endpoint with the correct action, index, and delivery method`() {
        establishSession()
        mockAPI.willReturnInsufficientAuthorization()

        try {
            client.challengePhone(index = 2, deliveryMethod = PhoneDeliveryMethod.VOICE).execute()
        } catch (_: EmbeddedAuthException) {
        }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("action"), `is`("action:challenge:phone:v1"))
        assertThat(body.getInt("index"), `is`(2))
        assertThat(body.getString("delivery_method"), `is`("voice"))
    }

    @Test
    public fun `challengePhone defaults the delivery method to text`() {
        establishSession()
        mockAPI.willReturnInsufficientAuthorization()

        try {
            client.challengePhone(index = 1).execute()
        } catch (_: EmbeddedAuthException) {
        }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("delivery_method"), `is`("text"))
    }

    @Test
    public fun `challengePhone surfaces VerifyOtp next action with SMS channel`() {
        establishSession()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_SMS)

        val error = assertEmbeddedError { client.challengePhone(index = 0, deliveryMethod = PhoneDeliveryMethod.TEXT).execute() }

        assertThat(error.nextActions, hasSize(1))
        val action = error.nextActions[0] as NextAction.VerifyOtp
        assertThat(action.channel, `is`(OtpChannel.SMS))
    }

    // ── challengePush ───────────────────────────────────────────────────────────

    @Test
    public fun `challengePush should fail with no_active_session when no flow is in progress`() {
        val error = assertEmbeddedError { client.challengePush(index = 0).execute() }
        assertThat(error.code, `is`("no_active_session"))
        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `challengePush should POST the authorize endpoint with the correct action and index`() {
        establishSession()
        mockAPI.willReturnInsufficientAuthorization()

        try {
            client.challengePush(index = 0).execute()
        } catch (_: EmbeddedAuthException) {
        }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("action"), `is`("action:challenge:push:v1"))
        assertThat(body.getInt("index"), `is`(0))
    }

    @Test
    public fun `challengePush surfaces VerifyOob next action`() {
        establishSession()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OOB)

        val error = assertEmbeddedError { client.challengePush(index = 0).execute() }

        assertThat(error.nextActions, hasSize(1))
        val action = error.nextActions[0] as NextAction.VerifyOob
        assertThat(action.pollInMs, `is`(5000))
    }

    // ── verifyOob ───────────────────────────────────────────────────────────────

    @Test
    public fun `verifyOob should fail with no_active_session when no flow is in progress`() {
        val error = assertEmbeddedError { client.verifyOob().execute() }
        assertThat(error.code, `is`("no_active_session"))
        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `verifyOob should POST the authorize endpoint with the correct action`() {
        establishSession()
        mockAPI.willReturnInsufficientAuthorization()

        try {
            client.verifyOob().execute()
        } catch (_: EmbeddedAuthException) {
        }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("action"), `is`("action:verify:oob:v1"))
    }

    @Test
    public fun `verifyOob should exchange the code and return credentials on 200`() {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.verifyOob().execute()

        assertThat(credentials.idToken, `is`(EmbeddedAuthMockServer.ID_TOKEN))
        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
    }

    @Test
    public fun `the session is cleared after a successful verifyOob exchange`() {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.verifyOob().execute()

        val error = assertEmbeddedError { client.verifyOob().execute() }
        assertThat(error.code, `is`("no_active_session"))
    }

    @Test
    public fun `verifyOob surfaces authorization_pending reason on 403`() {
        establishSession()
        mockAPI.server.enqueue(mockAPI.responseWithJSON(
            """{"error":"insufficient_authorization","error_description":"authorization_pending","auth_session":"${EmbeddedAuthMockServer.AUTH_SESSION}","next":[${EmbeddedAuthMockServer.NEXT_VERIFY_OOB}]}""",
            403
        ))

        val error = assertEmbeddedError { client.verifyOob().execute() }

        assertThat(error.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        val insuff = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(insuff.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.AUTHORIZATION_PENDING))
        assertThat(insuff.nextActions, hasSize(1))
    }

    @Test
    public fun `verifyOob surfaces slow_down reason on 403`() {
        establishSession()
        mockAPI.server.enqueue(mockAPI.responseWithJSON(
            """{"error":"insufficient_authorization","error_description":"slow_down","auth_session":"${EmbeddedAuthMockServer.AUTH_SESSION}","next":[${EmbeddedAuthMockServer.NEXT_VERIFY_OOB}]}""",
            403
        ))

        val error = assertEmbeddedError { client.verifyOob().execute() }

        assertThat(error.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        val insuff = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(insuff.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.SLOW_DOWN))
    }

    // ── verifyRecoveryCode ──────────────────────────────────────────────────────

    @Test
    public fun `verifyRecoveryCode should fail with no_active_session when no flow is in progress`() {
        val error = assertEmbeddedError { client.verifyRecoveryCode("CODE-123").execute() }
        assertThat(error.code, `is`("no_active_session"))
        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `verifyRecoveryCode should POST the authorize endpoint with the correct action and code`() {
        establishSession()
        mockAPI.willReturnInsufficientAuthorization()

        try {
            client.verifyRecoveryCode("RECOVERY-CODE-XYZ").execute()
        } catch (_: EmbeddedAuthException) {
        }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("action"), `is`("action:verify:recovery-code:v1"))
        assertThat(body.getString("code"), `is`("RECOVERY-CODE-XYZ"))
    }

    @Test
    public fun `verifyRecoveryCode surfaces ConfirmRecoveryCode next action on continuation`() {
        establishSession()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_RECOVERY_CODE)

        val error = assertEmbeddedError { client.verifyRecoveryCode("RECOVERY-CODE-OLD").execute() }

        assertThat(error.nextActions, hasSize(1))
        val action = error.nextActions[0] as NextAction.ConfirmRecoveryCode
        assertThat(action.newCode, `is`("NEW-CODE-XYZ"))
    }

    // ── confirmRecoveryCode ─────────────────────────────────────────────────────

    @Test
    public fun `confirmRecoveryCode should fail with no_active_session when no flow is in progress`() {
        val error = assertEmbeddedError { client.confirmRecoveryCode().execute() }
        assertThat(error.code, `is`("no_active_session"))
        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `confirmRecoveryCode should POST the authorize endpoint with the correct action`() {
        establishSession()
        mockAPI.willReturnInsufficientAuthorization()

        try {
            client.confirmRecoveryCode().execute()
        } catch (_: EmbeddedAuthException) {
        }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("action"), `is`("action:confirm:recovery-code:v1"))
    }

    @Test
    public fun `confirmRecoveryCode should exchange the code and return credentials on 200`() {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.confirmRecoveryCode().execute()

        assertThat(credentials.idToken, `is`(EmbeddedAuthMockServer.ID_TOKEN))
        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
    }

    @Test
    public fun `the session is cleared after a successful confirmRecoveryCode exchange`() {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.confirmRecoveryCode().execute()

        val error = assertEmbeddedError { client.confirmRecoveryCode().execute() }
        assertThat(error.code, `is`("no_active_session"))
    }

    // ── signup / confirmSignup ──────────────────────────────────────────────────

    @Test
    public fun `authorize continuation surfaces Signup with a required email identifier`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL, EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_REQUIRED)

        val error = assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        assertThat(error.nextActions, hasSize(2))
        val signup = error.nextActions[1] as NextAction.Signup
        assertThat(signup.capability, `is`(EmbeddedCapability.SIGNUP))
        assertThat(signup.identifiers, `is`(listOf(SignupIdentifier(IdentifierType.EMAIL, required = true))))
    }

    @Test
    public fun `authorize continuation surfaces Signup with an optional phone identifier`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_SIGNUP_PHONE_OPTIONAL)

        val error = assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        val signup = error.nextActions[0] as NextAction.Signup
        assertThat(signup.identifiers, `is`(listOf(SignupIdentifier(IdentifierType.PHONE, required = false))))
    }

    @Test
    public fun `authorize continuation surfaces Signup with both email and phone identifiers`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_AND_PHONE)

        val error = assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        val signup = error.nextActions[0] as NextAction.Signup
        assertThat(
            signup.identifiers,
            `is`(
                listOf(
                    SignupIdentifier(IdentifierType.EMAIL, required = true),
                    SignupIdentifier(IdentifierType.PHONE, required = false)
                )
            )
        )
    }

    @Test
    public fun `authorize continuation ignores signup identifiers the SDK does not model`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_SIGNUP_UNKNOWN_IDENTIFIER)

        val error = assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        val signup = error.nextActions[0] as NextAction.Signup
        assertThat(signup.identifiers, `is`(listOf(SignupIdentifier(IdentifierType.EMAIL, required = true))))
    }

    @Test
    public fun `authorize continuation drops a Signup action without identifiers`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL, EmbeddedAuthMockServer.NEXT_SIGNUP_NO_IDENTIFIERS)

        val error = assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        assertThat(error.nextActions, `is`(listOf<NextAction>(NextAction.IdentifyEmail)))
    }

    @Test
    public fun `authorize continuation drops a Signup action with empty identifiers`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_SIGNUP_EMPTY_IDENTIFIERS)

        val error = assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        assertThat(error.nextActions, `is`(empty()))
    }

    @Test
    public fun `authorize continuation skips a signup identifier without a required flag and keeps the valid ones`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_SIGNUP_PHONE_NO_REQUIRED)

        val error = assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        val signup = error.nextActions[0] as NextAction.Signup
        assertThat(signup.identifiers, `is`(listOf(SignupIdentifier(IdentifierType.EMAIL, required = true))))
    }

    @Test
    public fun `authorize continuation skips a signup identifier whose required flag is not a boolean`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_NON_BOOLEAN_REQUIRED)

        val error = assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        val signup = error.nextActions[0] as NextAction.Signup
        assertThat(signup.identifiers, `is`(listOf(SignupIdentifier(IdentifierType.PHONE, required = false))))
    }

    @Test
    public fun `authorize continuation drops a Signup action whose only identifier has no required flag`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_SIGNUP_NO_REQUIRED)

        val error = assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        assertThat(error.nextActions, `is`(empty()))
    }

    @Test
    public fun `signup await POSTs the signup action and rotates the session`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnContinuationWith(
            EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL,
            authSession = EmbeddedAuthMockServer.ROTATED_AUTH_SESSION
        )

        val error = assertEmbeddedErrorSuspending { client.signup().await() }

        assertThat(error.nextActions, `is`(listOf<NextAction>(NextAction.IdentifyEmail)))
        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.keys().asSequence().toSet(), `is`(setOf("auth_session", "action", "client_id")))
        assertThat(body.getString("action"), `is`("action:signup:v1"))
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
        assertThat(body.getString("client_id"), `is`(CLIENT_ID))

        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CHALLENGE_EMAIL)
        assertEmbeddedErrorSuspending { client.identify("jane@example.com", IdentifierType.EMAIL).await() }
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `signup await surfaces NoNextSteps as a terminal error and clears the session`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnNoNextSteps()

        val error = assertEmbeddedErrorSuspending { client.signup().await() }

        assertThat(error.error, `is`(EmbeddedAuthError.NoNextSteps))
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.signup().await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `verifyOtp await surfaces ConfirmSignup once the signup identifier is verified`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP)

        val error = assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }

        assertThat(error.nextActions, `is`(listOf<NextAction>(NextAction.ConfirmSignup(null, null))))
        assertThat(error.nextActions[0].capability, `is`(EmbeddedCapability.CONFIRM_SIGNUP))
    }

    @Test
    public fun `confirmSignup await POSTs the confirm action, returns credentials and clears the session`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.confirmSignup().await()

        assertThat(credentials.idToken, `is`(EmbeddedAuthMockServer.ID_TOKEN))
        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.keys().asSequence().toSet(), `is`(setOf("auth_session", "action", "client_id")))
        assertThat(body.getString("action"), `is`("action:signup:confirm:v1"))
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
        assertThat(bodyOf(mockAPI.takeRequest()).getString("code"), `is`(EmbeddedAuthMockServer.AUTHORIZATION_CODE))

        val followOn = assertEmbeddedErrorSuspending { client.confirmSignup().await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `confirmSignup await surfaces an account that could not be created as InvalidRequest and clears the session`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAccountNotCreated()

        val error = assertEmbeddedErrorSuspending { client.confirmSignup().await() }

        assertThat(error.error, `is`(EmbeddedAuthError.InvalidRequest))
        assertThat(error.statusCode, `is`(400))
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.confirmSignup().await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `confirmSignup await keeps the session on a 5xx so it can be retried`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnPlainTextError()

        assertEmbeddedErrorSuspending { client.confirmSignup().await() }
        mockAPI.takeRequest()

        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        val credentials = client.confirmSignup().await()

        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
    }

    @Test
    public fun `confirmSignup await clears the session when the token exchange fails`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokensWithoutIdToken()

        assertEmbeddedErrorSuspending { client.confirmSignup().await() }
        mockAPI.takeRequest()
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.confirmSignup().await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `confirmSignup await surfaces an MFA continuation and rotates the session`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnContinuationWith(
            EmbeddedAuthMockServer.NEXT_CHALLENGE_PHONE,
            authSession = EmbeddedAuthMockServer.ROTATED_AUTH_SESSION
        )

        val error = assertEmbeddedErrorSuspending { client.confirmSignup().await() }
        mockAPI.takeRequest()

        assertThat(error.error, instanceOf(EmbeddedAuthError.InsufficientAuthorization::class.java))
        assertThat(error.nextActions[0], instanceOf(NextAction.ChallengePhone::class.java))

        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_SMS)
        assertEmbeddedErrorSuspending { client.challengePhone().await() }
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `confirmSignup await surfaces NoEligibleFactors and clears the session`(): Unit = runTest {
        establishSession()
        mockAPI.server.enqueue(mockAPI.responseWithJSON(
            """{"error":"access_denied","error_description":"no_eligible_factors"}""",
            403
        ))

        val error = assertEmbeddedErrorSuspending { client.confirmSignup().await() }

        assertThat(error.error, `is`(EmbeddedAuthError.NoEligibleFactors))
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.confirmSignup().await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    // ── signup password ──────────────────────────────────────────────────────────

    @Test
    public fun `authorize reports a required signup password`(): Unit = runTest {
        val signup = firstSignupAction(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_REQUIRED)

        assertThat(signup.passwordRequirement, `is`(CredentialRequirement.REQUIRED))
    }

    @Test
    public fun `authorize reports an optional signup password`(): Unit = runTest {
        val signup = firstSignupAction(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_OPTIONAL)

        assertThat(signup.passwordRequirement, `is`(CredentialRequirement.OPTIONAL))
    }

    @Test
    public fun `authorize reports no signup password when the connection collects none`(): Unit = runTest {
        val signup = firstSignupAction(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_REQUIRED)

        assertThat(signup.passwordRequirement, `is`(CredentialRequirement.NONE))
    }

    @Test
    public fun `confirm offer carries the password rules and the requirement announced by the signup action`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_REQUIRED)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)

        val error = assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }

        val password = (error.nextActions[0] as NextAction.ConfirmSignup).password!!
        assertThat(password.required, `is`(true))
        assertThat(password.complexity.minLength, `is`(8))
        assertThat(
            password.complexity.characterTypes,
            `is`(listOf(SignupPasswordComplexity.CharacterType.LOWERCASE, SignupPasswordComplexity.CharacterType.NUMBER))
        )
    }

    @Test
    public fun `confirm offer reports an optional password as not required`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_OPTIONAL)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)

        val error = assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }

        assertThat((error.nextActions[0] as NextAction.ConfirmSignup).password!!.required, `is`(false))
    }

    @Test
    public fun `confirm offer keeps the requirement through steps that don't repeat the signup action`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_REQUIRED)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL)
        assertEmbeddedErrorSuspending { client.signup().await() }
        mockAPI.takeRequest()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)

        val error = assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }

        assertThat((error.nextActions[0] as NextAction.ConfirmSignup).password!!.required, `is`(true))
    }

    @Test
    public fun `confirm offer is not required when no signup action announced a password`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)

        val error = assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }

        assertThat((error.nextActions[0] as NextAction.ConfirmSignup).password!!.required, `is`(false))
    }

    @Test
    public fun `a new authorize forgets the requirement of the previous flow`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_REQUIRED)
        establishSignupSession(EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)

        val error = assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }

        assertThat((error.nextActions[0] as NextAction.ConfirmSignup).password!!.required, `is`(false))
    }

    @Test
    public fun `confirmSignup await sends the password unchanged and completes the flow`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.confirmSignup(" Pa55 word ").await()

        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.keys().asSequence().toSet(), `is`(setOf("auth_session", "action", "client_id", "password")))
        assertThat(body.getString("password"), `is`(" Pa55 word "))
        mockAPI.takeRequest()

        val followOn = assertEmbeddedErrorSuspending { client.confirmSignup(" Pa55 word ").await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `confirmSignup await doesn't send an empty password`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup("").await()

        assertThat(bodyOf(mockAPI.takeRequest()).has("password"), `is`(false))
    }

    @Test
    public fun `confirmSignup await leaves a password the connection doesn't collect to the server`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_REQUIRED)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP)
        assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnSignupPasswordError("password_not_accepted", EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP)

        val error = assertEmbeddedErrorSuspending { client.confirmSignup("Pa55word1").await() }

        assertThat(bodyOf(mockAPI.takeRequest()).getString("password"), `is`("Pa55word1"))
        val failure = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(failure.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_NOT_ACCEPTED))
        assertThat(failure.nextActions, `is`(listOf<NextAction>(NextAction.ConfirmSignup(null, null))))
    }

    @Test
    public fun `password_required from the server makes the re-offered confirm required`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_OPTIONAL)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)
        assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnSignupPasswordError("password_required")

        val error = assertEmbeddedErrorSuspending { client.confirmSignup("Pa55word1").await() }
        mockAPI.takeRequest()

        val failure = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(failure.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_REQUIRED))
        assertThat((failure.nextActions[0] as NextAction.ConfirmSignup).password!!.required, `is`(true))
    }

    @Test
    public fun `password_required keeps the confirm required on the next step`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_OPTIONAL)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)
        assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnSignupPasswordError("password_required")
        assertEmbeddedErrorSuspending { client.confirmSignup().await() }
        mockAPI.takeRequest()
        mockAPI.willReturnSignupPasswordError("invalid_password")

        val error = assertEmbeddedErrorSuspending { client.confirmSignup("weak").await() }
        mockAPI.takeRequest()

        val failure = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat((failure.nextActions[0] as NextAction.ConfirmSignup).password!!.required, `is`(true))
    }

    @Test
    public fun `invalid_password re-offers confirm and rotates the session so the user can try again`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_REQUIRED)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)
        assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnSignupPasswordError("invalid_password")

        val error = assertEmbeddedErrorSuspending { client.confirmSignup("weak").await() }
        mockAPI.takeRequest()

        val failure = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(failure.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PASSWORD))
        assertThat((failure.nextActions[0] as NextAction.ConfirmSignup).password!!.required, `is`(true))

        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.confirmSignup("Str0ngPassw0rd").await()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
        assertThat(body.getString("password"), `is`("Str0ngPassw0rd"))
    }

    @Test
    public fun `challengeEmail await surfaces TooManyResendAttempts and clears the session`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnTooManyResendAttempts()

        val error = assertEmbeddedErrorSuspending { client.challengeEmail().await() }
        mockAPI.takeRequest()

        assertThat(error.error, `is`(EmbeddedAuthError.TooManyResendAttempts))
        val followOn = assertEmbeddedErrorSuspending { client.challengeEmail().await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    // ── signup passkey ──────────────────────────────────────────────────

    @Test
    public fun `authorize reports an offered signup passkey as optional`(): Unit = runTest {
        val signup = firstSignupAction(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSKEY_OPTIONAL)

        assertThat(signup.passkeyRequirement, `is`(CredentialRequirement.OPTIONAL))
        assertThat(signup.passwordRequirement, `is`(CredentialRequirement.NONE))
    }

    @Test
    public fun `authorize reports a password and a passkey offered together`(): Unit = runTest {
        val signup = firstSignupAction(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_AND_PASSKEY)

        assertThat(signup.passwordRequirement, `is`(CredentialRequirement.REQUIRED))
        assertThat(signup.passkeyRequirement, `is`(CredentialRequirement.OPTIONAL))
    }

    @Test
    public fun `authorize reports no signup passkey when none is offered`(): Unit = runTest {
        val signup = firstSignupAction(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_REQUIRED)

        assertThat(signup.passkeyRequirement, `is`(CredentialRequirement.NONE))
    }

    @Test
    public fun `the confirm offer carries the passkey options`(): Unit = runTest {
        val confirm = reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSKEY)

        val options = confirm.passkey!!.options
        assertThat(options.challenge, `is`("Y3JlYXRl"))
        assertThat(options.timeout, `is`(900000L))
        assertThat(options.rp.id, `is`("login.example.com"))
        assertThat(options.authenticatorSelection.residentKey, `is`(ResidentKey.REQUIRED))
        assertThat(confirm.password, `is`(nullValue()))
    }

    @Test
    public fun `confirmSignup with a passkey POSTs only the allowed passkey fields, returns credentials and clears the session`(): Unit = runTest {
        reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSKEY)
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.confirmSignup(PasskeyRegistration(registrationJson())).await()

        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
        val raw = mockAPI.takeRequest().body.readUtf8()
        val body = JSONObject(raw)
        assertThat(body.keys().asSequence().toSet(), `is`(setOf("auth_session", "action", "client_id", "passkey")))
        assertThat(body.getString("action"), `is`("action:signup:confirm:v1"))
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
        val passkey = body.getJSONObject("passkey")
        assertThat(passkey.keys().asSequence().toSet(), `is`(setOf("id", "rawId", "type", "authenticatorAttachment", "clientExtensionResults", "response")))
        assertThat(
            passkey.getJSONObject("response").keys().asSequence().toSet(),
            `is`(setOf("clientDataJSON", "attestationObject", "transports", "authenticatorData", "publicKeyAlgorithm", "publicKey"))
        )
        assertThat(raw, containsString("\"publicKeyAlgorithm\":-7"))
        assertThat(raw, not(containsString("-7.0")))
        val after = assertEmbeddedErrorSuspending { client.confirmSignup(PasskeyRegistration(registrationJson())).await() }
        assertThat(after.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `confirmSignup with a passkey sends no password`(): Unit = runTest {
        reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD_AND_PASSKEY)
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup(PasskeyRegistration(registrationJson())).await()

        assertThat(bodyOf(mockAPI.takeRequest()).has("password"), `is`(false))
    }

    @Test
    public fun `confirmSignup with a passkey reports no active session before checking the registration`(): Unit = runTest {
        val error = assertEmbeddedErrorSuspending { client.confirmSignup(PasskeyRegistration("""{"id":"a"}""")).await() }

        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
        assertThat(mockAPI.server.requestCount, `is`(0))
    }

    @Test
    public fun `confirmSignup with an invalid passkey registration sends no request and keeps the session`(): Unit = runTest {
        reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSKEY)
        val sentBefore = mockAPI.server.requestCount

        val error = assertEmbeddedErrorSuspending { client.confirmSignup(PasskeyRegistration("""{"id":"a"}""")).await() }

        assertThat(error.error, `is`(EmbeddedAuthError.InvalidInput))
        assertThat(error.code, `is`("invalid_input"))
        assertThat(mockAPI.server.requestCount, `is`(sentBefore))
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.confirmSignup(PasskeyRegistration(registrationJson())).await()
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
    }

    @Test
    public fun `passkey_registration_failed offers the new passkey options and rotates the session`(): Unit = runTest {
        reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSKEY)
        mockAPI.willReturnPasskeyRegistrationFailed(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSKEY_FRESH)

        val error = assertEmbeddedErrorSuspending { client.confirmSignup(PasskeyRegistration(registrationJson())).await() }
        mockAPI.takeRequest()

        val failure = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(failure.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.PASSKEY_REGISTRATION_FAILED))
        val passkey = (failure.nextActions[0] as NextAction.ConfirmSignup).passkey!!
        assertThat(passkey.options.challenge, `is`("bmV3LWNoYWxsZW5nZQ"))
        assertThat(passkey.requestJson, containsString("bmV3LWNoYWxsZW5nZQ"))
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.confirmSignup(PasskeyRegistration(registrationJson())).await()
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `the confirm offer keeps whole numbers in the request json for Credential Manager`(): Unit = runTest {
        val confirm = reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSKEY)

        val json = confirm.passkey!!.requestJson

        assertThat(json, containsString("\"timeout\":900000"))
        assertThat(json, containsString("\"alg\":-8"))
        assertThat(json, containsString("\"alg\":-7"))
        assertThat(json, containsString("\"alg\":-257"))
        assertThat(json, not(containsString(".0")))
    }

    @Test
    public fun `after a rejected passkey the user can finish with a password instead`(): Unit = runTest {
        reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD_AND_PASSKEY)
        mockAPI.willReturnPasskeyRegistrationFailed(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD_AND_PASSKEY)
        val error = assertEmbeddedErrorSuspending { client.confirmSignup(PasskeyRegistration(registrationJson())).await() }
        mockAPI.takeRequest()
        val reoffered = error.nextActions[0] as NextAction.ConfirmSignup
        assertThat(reoffered.password!!.required, `is`(true))
        assertThat(reoffered.passkey, `is`(notNullValue()))
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup("Pa55word1").await()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("password"), `is`("Pa55word1"))
        assertThat(body.has("passkey"), `is`(false))
    }

    @Test
    public fun `confirmSignup with a passkey surfaces an account that could not be created as InvalidRequest and clears the session`(): Unit = runTest {
        reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSKEY)
        mockAPI.willReturnAccountNotCreated()

        val error = assertEmbeddedErrorSuspending { client.confirmSignup(PasskeyRegistration(registrationJson())).await() }
        mockAPI.takeRequest()

        assertThat(error.error, `is`(EmbeddedAuthError.InvalidRequest))
        val after = assertEmbeddedErrorSuspending { client.confirmSignup(PasskeyRegistration(registrationJson())).await() }
        assertThat(after.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `a password error keeps the passkey options on the re-offered confirm`(): Unit = runTest {
        reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD_AND_PASSKEY)
        mockAPI.willReturnSignupPasswordError("invalid_password", EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD_AND_PASSKEY)

        val error = assertEmbeddedErrorSuspending { client.confirmSignup("weak").await() }
        mockAPI.takeRequest()

        val confirm = (error.error as EmbeddedAuthError.InsufficientAuthorization).nextActions[0] as NextAction.ConfirmSignup
        assertThat(confirm.passkey!!.options.challenge, `is`("Y3JlYXRl"))
        assertThat(confirm.password!!.complexity.minLength, `is`(8))
    }

    @Test
    public fun `a malformed passkey offer leaves the confirm without a passkey`(): Unit = runTest {
        val confirm = reachConfirm("""{ "action": "action:signup:confirm:v1", "authn_params_public_key": { "challenge": "c" } }""")

        assertThat(confirm.passkey, `is`(nullValue()))
    }

    @Test
    public fun `confirmSignup with a passkey keeps the session on a 5xx so it can be retried`(): Unit = runTest {
        reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSKEY)
        mockAPI.willReturnPlainTextError()

        assertEmbeddedErrorSuspending { client.confirmSignup(PasskeyRegistration(registrationJson())).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.confirmSignup(PasskeyRegistration(registrationJson())).await()

        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
    }

    // ── verifyPasskey ────────────────────────────────────────────────────────────

    @Test
    public fun `authorize surfaces the passkey offer next to the other first factors`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(
            EmbeddedAuthMockServer.NEXT_IDENTIFY_EMAIL,
            EmbeddedAuthMockServer.NEXT_VERIFY_PASSKEY
        )

        val error = assertEmbeddedErrorSuspending {
            client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await()
        }

        val offer = error.nextActions[1] as NextAction.VerifyPasskey
        assertThat(error.nextActions[0], `is`(NextAction.IdentifyEmail as NextAction))
        assertThat(offer.options.challenge, `is`("Y2hhbGxlbmdl"))
        assertThat(offer.options.timeout, `is`(900000L))
        assertThat(offer.options.rpId, `is`("login.example.com"))
        assertThat(offer.options.userVerification, `is`(UserVerification.PREFERRED))
        val requestJson = JSONObject(offer.requestJson)
        assertThat(requestJson.getString("challenge"), `is`("Y2hhbGxlbmdl"))
        assertThat(offer.requestJson, containsString("\"timeout\":900000"))
        assertThat(offer.requestJson, not(containsString("900000.0")))
    }

    @Test
    public fun `verifyPasskey await POSTs exactly the schema fields and returns credentials`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.verifyPasskey(PasskeyAssertion(passkeyAssertion())).await()

        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
        val authorize = mockAPI.takeRequest()
        assertThat(authorize.requestUrl?.encodedPath, `is`("/e/authorize"))
        val body = bodyOf(authorize)
        assertThat(body.keys().asSequence().toSet(), `is`(setOf("auth_session", "action", "client_id", "authn_response")))
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
        assertThat(body.getString("action"), `is`("action:verify:passkey:v1"))
        assertThat(body.getString("client_id"), `is`(CLIENT_ID))
        val response = body.getJSONObject("authn_response")
        assertThat(
            response.keys().asSequence().toSet(),
            `is`(setOf("id", "rawId", "type", "response", "authenticatorAttachment", "clientExtensionResults"))
        )
        assertThat(response.getString("id"), `is`("credential-id"))
        assertThat(response.getString("type"), `is`("public-key"))
        assertThat(response.getString("authenticatorAttachment"), `is`("platform"))
        assertThat(response.getJSONObject("clientExtensionResults").getJSONObject("credProps").getBoolean("rk"), `is`(true))
        val inner = response.getJSONObject("response")
        assertThat(
            inner.keys().asSequence().toSet(),
            `is`(setOf("clientDataJSON", "authenticatorData", "signature", "userHandle"))
        )
        assertThat(inner.getString("userHandle"), `is`("user-handle"))
        assertThat(mockAPI.takeRequest().requestUrl?.encodedPath, `is`("/oauth/token"))

        val followOn = assertEmbeddedErrorSuspending { client.verifyPasskey(PasskeyAssertion(passkeyAssertion())).await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `verifyPasskey await reports no active session before checking the assertion`(): Unit = runTest {
        val error = assertEmbeddedErrorSuspending { client.verifyPasskey(PasskeyAssertion("""{"id":"a"}""")).await() }

        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
        assertThat(mockAPI.server.requestCount, `is`(0))
    }

    @Test
    public fun `verifyPasskey await rejects an invalid assertion without sending a request and keeps the session`(): Unit = runTest {
        establishSession()
        val sentBefore = mockAPI.server.requestCount

        val error = assertEmbeddedErrorSuspending { client.verifyPasskey(PasskeyAssertion("""{"id":"a"}""")).await() }

        assertThat(error.error, `is`(EmbeddedAuthError.InvalidInput))
        assertThat(error.code, `is`("invalid_input"))
        assertThat(error.statusCode, `is`(0))
        assertThat(mockAPI.server.requestCount, `is`(sentBefore))

        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        client.verifyPasskey(PasskeyAssertion(passkeyAssertion())).await()

        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
    }

    @Test
    public fun `verifyPasskey await surfaces invalid_passkey with a fresh offer and rotates the session`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnInvalidPasskey()

        val error = assertEmbeddedErrorSuspending { client.verifyPasskey(PasskeyAssertion(passkeyAssertion())).await() }
        mockAPI.takeRequest()

        val pending = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(pending.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PASSKEY))
        val offer = pending.nextActions[0] as NextAction.VerifyPasskey
        assertThat(offer.options.challenge, `is`("ZnJlc2g"))

        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        val credentials = client.verifyPasskey(PasskeyAssertion(passkeyAssertion())).await()

        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    // ── Session preservation on MFA errors ───────────────────────────────────────

    @Test
    public fun `session is preserved on authorization_pending (push polling)`() {
        // Verify that after authorization_pending, the session is NOT cleared
        // (subsequent verifyOob can continue polling)
        establishSession()
        mockAPI.server.enqueue(mockAPI.responseWithJSON(
            """{"error":"insufficient_authorization","error_description":"authorization_pending","auth_session":"${EmbeddedAuthMockServer.AUTH_SESSION}","next":[${EmbeddedAuthMockServer.NEXT_VERIFY_OOB}]}""",
            403
        ))

        try {
            client.verifyOob().execute()
        } catch (_: EmbeddedAuthException) {
        }
        mockAPI.takeRequest()

        // Now verify the session is still available for the next call
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.verifyOob().execute()
        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))

        // Verify the second verifyOob used the preserved session
        val secondRequest = mockAPI.takeRequest()
        val secondBody = bodyOf(secondRequest)
        assertThat(secondBody.getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))
    }

    @Test
    public fun `session is rotated across push polls`() {
        // A pending push can rotate auth_session; the next verifyOob must send the new value.
        establishSession()
        mockAPI.server.enqueue(mockAPI.responseWithJSON(
            """{"error":"insufficient_authorization","error_description":"authorization_pending","auth_session":"${EmbeddedAuthMockServer.ROTATED_AUTH_SESSION}","next":[${EmbeddedAuthMockServer.NEXT_VERIFY_OOB}]}""",
            403
        ))

        try {
            client.verifyOob().execute()
        } catch (_: EmbeddedAuthException) {
        }
        // First poll still carries the original session.
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.AUTH_SESSION))

        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.verifyOob().execute()
        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))

        // The second poll must use the rotated session returned by the pending continuation.
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `session is cleared on authorization_rejected (terminal error)`() {
        establishSession()
        mockAPI.server.enqueue(mockAPI.responseWithJSON(
            """{"error":"access_denied","error_description":"authorization_rejected"}""",
            403
        ))

        val error = assertEmbeddedError { client.verifyOob().execute() }
        assertThat(error.error, `is`(EmbeddedAuthError.AuthorizationRejected))
        mockAPI.takeRequest()

        // After terminal error, session is cleared → next call → noActiveSession
        val error2 = assertEmbeddedError { client.verifyOob().execute() }
        assertThat(error2.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `session is cleared on no_eligible_factors (terminal error)`() {
        establishSession()
        mockAPI.server.enqueue(mockAPI.responseWithJSON(
            """{"error":"access_denied","error_description":"no_eligible_factors"}""",
            403
        ))

        val error = assertEmbeddedError { client.verifyRecoveryCode("CODE").execute() }
        assertThat(error.error, `is`(EmbeddedAuthError.NoEligibleFactors))
        mockAPI.takeRequest()

        // After terminal error, session is cleared
        val error2 = assertEmbeddedError { client.verifyRecoveryCode("CODE").execute() }
        assertThat(error2.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    // ── extensibility ───────────────────────────────────────────────────────────

    @Test
    public fun `adapter reads the custom error from access_denied`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAccessDeniedWithCustomError("denied", "blocked", "Your account is blocked.")

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        assertThat(error.error, `is`(EmbeddedAuthError.AccessDenied))
        assertThat(error.customErrorCode, `is`("blocked"))
        assertThat(error.customErrorMessage, `is`("Your account is blocked."))
    }

    @Test
    public fun `adapter reads a custom message without a code`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAccessDeniedWithCustomError("denied", null, "Your account is blocked.")

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        assertThat(error.customErrorCode, `is`(nullValue()))
        assertThat(error.customErrorMessage, `is`("Your account is blocked."))
    }

    @Test
    public fun `adapter reads a custom code without a message`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAccessDeniedWithCustomError("validation_error", "bad_name", null)

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        assertThat(error.customErrorCode, `is`("bad_name"))
        assertThat(error.customErrorMessage, `is`(nullValue()))
    }

    @Test
    public fun `adapter reads the custom error from insufficient_authorization`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnSignupRecoverableWithCustomError("validation_error", "bad_name", "Name is invalid.")

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        assertThat(error.error is EmbeddedAuthError.InsufficientAuthorization, `is`(true))
        assertThat(error.customErrorCode, `is`("bad_name"))
        assertThat(error.customErrorMessage, `is`("Name is invalid."))
    }

    @Test
    public fun `adapter leaves the custom error null when neither field is sent`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnNoNextSteps()

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        assertThat(error.customErrorCode, `is`(nullValue()))
        assertThat(error.customErrorMessage, `is`(nullValue()))
    }

    @Test
    public fun `adapter treats empty custom error values as null`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAccessDeniedWithRawFields(""""custom_error_code": "", "custom_error_message": """"")

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        assertThat(error.customErrorCode, `is`(nullValue()))
        assertThat(error.customErrorMessage, `is`(nullValue()))
    }

    @Test
    public fun `adapter ignores custom error values that are not strings`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAccessDeniedWithRawFields(""""custom_error_code": 5, "custom_error_message": true""")

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        assertThat(error.customErrorCode, `is`(nullValue()))
        assertThat(error.customErrorMessage, `is`(nullValue()))
    }

    @Test
    public fun `a post-login validation_error is AccessDenied with the custom error`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAccessDeniedWithCustomError("validation_error", "bad_name", "Name is invalid.")

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        assertThat(error.error, `is`(EmbeddedAuthError.AccessDenied))
        assertThat(error.description, `is`("validation_error"))
        assertThat(error.customErrorCode, `is`("bad_name"))
        assertThat(error.customErrorMessage, `is`("Name is invalid."))
    }

    @Test
    public fun `the custom error survives the re-offered confirm on a password-required connection`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_REQUIRED)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)
        assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnSignupRecoverableWithCustomError("validation_error", "bad_name", "Name is invalid.")

        val error = assertEmbeddedErrorSuspending { client.confirmSignup("Pa55word1").await() }

        assertThat(error.customErrorCode, `is`("bad_name"))
        assertThat(error.customErrorMessage, `is`("Name is invalid."))
        assertThat((error.nextActions[0] as NextAction.ConfirmSignup).password!!.required, `is`(true))
    }

    @Test
    public fun `the custom error isn't in the exception message`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAccessDeniedWithCustomError("denied", "blocked", "Your account is blocked.")

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        assertThat(error.message, `is`("denied"))
        assertThat(error.toString().contains("Your account is blocked."), `is`(false))
        assertThat(error.toString().contains("blocked"), `is`(false))
    }

    @Test
    public fun `adapter maps insufficient_authorization + validation_error to reason VALIDATION_ERROR`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnSignupPasswordError("validation_error")

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        val failure = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(failure.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.VALIDATION_ERROR))
    }

    @Test
    public fun `adapter maps insufficient_authorization + custom_fields_max_size_exceeded to reason CUSTOM_FIELDS_MAX_SIZE_EXCEEDED`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnSignupPasswordError("custom_fields_max_size_exceeded")

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        val failure = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(failure.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.CUSTOM_FIELDS_MAX_SIZE_EXCEEDED))
    }

    @Test
    public fun `adapter maps insufficient_authorization + password_leaked to reason PASSWORD_LEAKED`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnSignupPasswordError("password_leaked")

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        val failure = error.error as EmbeddedAuthError.InsufficientAuthorization
        assertThat(failure.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_LEAKED))
    }

    @Test
    public fun `access_denied + password_leaked stays PasswordLeaked`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnPasswordLeaked()

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        assertThat(error.error, `is`(EmbeddedAuthError.PasswordLeaked))
    }

    @Test
    public fun `access_denied + validation_error stays AccessDenied`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAccessDeniedWithCustomError("validation_error", null, null)

        val error = assertEmbeddedErrorSuspending { client.verifyPassword("x").await() }

        assertThat(error.error, `is`(EmbeddedAuthError.AccessDenied))
    }

    @Test
    public fun `a signup validation_error keeps the flow open on the rotated session`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_REQUIRED)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)
        assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnSignupRecoverableWithCustomError("validation_error", null, "Name is invalid.")
        val error = assertEmbeddedErrorSuspending { client.confirmSignup("Pa55word1").await() }
        mockAPI.takeRequest()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup("Pa55word1").await()

        assertThat(
            (error.error as EmbeddedAuthError.InsufficientAuthorization).reason,
            `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.VALIDATION_ERROR)
        )
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `a leaked signup password keeps the flow open`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_REQUIRED)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)
        assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnSignupPasswordError("password_leaked")
        val error = assertEmbeddedErrorSuspending { client.confirmSignup("Pa55word1").await() }
        mockAPI.takeRequest()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup("An0ther-Pa55word").await()

        assertThat(
            (error.error as EmbeddedAuthError.InsufficientAuthorization).reason,
            `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_LEAKED)
        )
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `confirmSignup sends custom_fields next to the password`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup("Pa55word1", mapOf("ulp_name" to "Jane", "ulp_plan" to "pro")).await()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("password"), `is`("Pa55word1"))
        val fields = body.getJSONObject("custom_fields")
        assertThat(fields.keys().asSequence().toSet(), `is`(setOf("ulp_name", "ulp_plan")))
        assertThat(fields.getString("ulp_name"), `is`("Jane"))
        assertThat(fields.getString("ulp_plan"), `is`("pro"))
    }

    @Test
    public fun `confirmSignup without custom fields sends no custom_fields`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup("Pa55word1").await()

        assertThat(bodyOf(mockAPI.takeRequest()).has("custom_fields"), `is`(false))
    }

    @Test
    public fun `confirmSignup with an empty map sends no custom_fields`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup("Pa55word1", emptyMap()).await()

        assertThat(bodyOf(mockAPI.takeRequest()).has("custom_fields"), `is`(false))
    }

    @Test
    public fun `confirmSignup sends custom fields without a password`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup(customFields = mapOf("ulp_name" to "Jane")).await()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.has("password"), `is`(false))
        assertThat(body.getJSONObject("custom_fields").getString("ulp_name"), `is`("Jane"))
    }

    @Test
    public fun `confirmSignup with a passkey sends custom_fields next to the passkey`(): Unit = runTest {
        reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSKEY)
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup(PasskeyRegistration(registrationJson()), mapOf("ulp_name" to "Jane")).await()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.has("passkey"), `is`(true))
        assertThat(body.has("password"), `is`(false))
        val fields = body.getJSONObject("custom_fields")
        assertThat(fields.keys().asSequence().toSet(), `is`(setOf("ulp_name")))
        assertThat(fields.getString("ulp_name"), `is`("Jane"))
    }

    @Test
    public fun `confirmSignup with a passkey and an empty map sends no custom_fields`(): Unit = runTest {
        reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSKEY)
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup(PasskeyRegistration(registrationJson()), emptyMap()).await()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.has("passkey"), `is`(true))
        assertThat(body.has("custom_fields"), `is`(false))
    }

    @Test
    public fun `confirmSignup sends the custom fields as they were when the request was built`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        val customFields = hashMapOf("ulp_name" to "Jane")

        val request = client.confirmSignup("Pa55word1", customFields)
        customFields["ulp_name"] = "Changed"
        customFields["ulp_plan"] = "pro"
        request.await()

        val fields = bodyOf(mockAPI.takeRequest()).getJSONObject("custom_fields")
        assertThat(fields.keys().asSequence().toSet(), `is`(setOf("ulp_name")))
        assertThat(fields.getString("ulp_name"), `is`("Jane"))
    }

    @Test
    public fun `confirmSignup with a passkey sends the custom fields as they were when the request was built`(): Unit = runTest {
        reachConfirm(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSKEY)
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        val customFields = hashMapOf("ulp_name" to "Jane")

        val request = client.confirmSignup(PasskeyRegistration(registrationJson()), customFields)
        customFields["ulp_name"] = "Changed"
        request.await()

        assertThat(bodyOf(mockAPI.takeRequest()).getJSONObject("custom_fields").getString("ulp_name"), `is`("Jane"))
    }

    @Test
    public fun `confirmSignup sends custom field values as they are`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()
        val longValue = "x".repeat(2000)

        client.confirmSignup("Pa55word1", mapOf("note" to "line1\nline2", "long" to longValue)).await()

        val fields = bodyOf(mockAPI.takeRequest()).getJSONObject("custom_fields")
        assertThat(fields.getString("note"), `is`("line1\nline2"))
        assertThat(fields.getString("long"), `is`(longValue))
    }

    @Test
    public fun `custom_fields_max_size_exceeded keeps the flow open`(): Unit = runTest {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_REQUIRED)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_SIGNUP_PASSWORD)
        assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnSignupPasswordError("custom_fields_max_size_exceeded")
        val error = assertEmbeddedErrorSuspending {
            client.confirmSignup("Pa55word1", mapOf("big" to "x".repeat(1000))).await()
        }
        mockAPI.takeRequest()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmSignup("Pa55word1", mapOf("big" to "x")).await()

        assertThat(
            (error.error as EmbeddedAuthError.InsufficientAuthorization).reason,
            `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.CUSTOM_FIELDS_MAX_SIZE_EXCEEDED)
        )
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `invalid_custom_fields ends the flow`(): Unit = runTest {
        establishSession()
        mockAPI.willReturnInvalidCustomFields()

        val error = assertEmbeddedErrorSuspending { client.confirmSignup(customFields = mapOf("k" to "v")).await() }

        assertThat(error.error, `is`(EmbeddedAuthError.InvalidRequest))
        assertThat(error.statusCode, `is`(400))
        mockAPI.takeRequest()
        val followOn = assertEmbeddedErrorSuspending { client.confirmSignup().await() }
        assertThat(followOn.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `confirmSignup with custom fields and no flow fails with NoActiveSession and sends nothing`(): Unit = runTest {
        val before = mockAPI.server.requestCount

        val error = assertEmbeddedErrorSuspending { client.confirmSignup("Pa55word1", mapOf("k" to "v")).await() }

        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
        assertThat(mockAPI.server.requestCount, `is`(before))
    }

    // ── mfa enrollment ──────────────────────────────────────────────────────────

    @Test
    public fun `enrollTotp POSTs only the enroll action`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_TOTP)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP, EmbeddedAuthMockServer.NEXT_ENROLL_TOTP)

        assertEmbeddedErrorSuspending { client.enrollTotp().await() }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.keys().asSequence().toSet(), `is`(setOf("auth_session", "action", "client_id")))
        assertThat(body.getString("action"), `is`("action:enroll:totp:v1"))
    }

    @Test
    public fun `enrollTotp offers ConfirmTotp first and the enroll actions again`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_TOTP)
        mockAPI.willReturnRecoverable(
            "continue",
            EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP,
            EmbeddedAuthMockServer.NEXT_ENROLL_TOTP,
            EmbeddedAuthMockServer.NEXT_ENROLL_PHONE
        )

        val error = assertEmbeddedErrorSuspending { client.enrollTotp().await() }

        assertThat(
            error.nextActions,
            `is`(
                listOf(
                    NextAction.ConfirmTotp(TotpUri(EmbeddedAuthMockServer.TOTP_URI, "JBSWY3DPEHPK3PXP", "Example", "jane@example.com")),
                    NextAction.EnrollTotp,
                    NextAction.EnrollPhone(listOf(PhoneDeliveryMethod.TEXT, PhoneDeliveryMethod.VOICE))
                )
            )
        )
    }

    @Test
    public fun `enrollTotp uses the rotated session on the next call`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_TOTP)
        mockAPI.willReturnRecoverable("continue", EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)
        assertEmbeddedErrorSuspending { client.enrollTotp().await() }
        mockAPI.takeRequest()
        mockAPI.willReturnRecoverable("continue", EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)

        assertEmbeddedErrorSuspending { client.confirmTotp("123456").await() }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `enrollTotp without a flow fails with NoActiveSession and sends nothing`(): Unit = runTest {
        val error = assertEmbeddedErrorSuspending { client.enrollTotp().await() }

        assertThat(error.error, `is`(EmbeddedAuthError.NoActiveSession))
        assertThat(mockAPI.server.requestCount, `is`(0))
    }

    @Test
    public fun `enrollTotp surfaces too_many_authenticators as TooManyAuthenticators and clears the session`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_TOTP)
        mockAPI.willReturnAccessDeniedWith("too_many_authenticators")

        val error = assertEmbeddedErrorSuspending { client.enrollTotp().await() }
        mockAPI.takeRequest()

        assertThat(error.error, `is`(EmbeddedAuthError.TooManyAuthenticators))
        assertThat(error.description, `is`("too_many_authenticators"))
        val next = assertEmbeddedErrorSuspending { client.enrollTotp().await() }
        assertThat(next.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `confirmTotp POSTs the code as otp`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        client.confirmTotp("123456").await()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.keys().asSequence().toSet(), `is`(setOf("auth_session", "action", "client_id", "otp")))
        assertThat(body.getString("otp"), `is`("123456"))
        assertThat(body.getString("action"), `is`("action:confirm:totp:v1"))
    }

    @Test
    public fun `confirmTotp returns credentials and exchanges the code with the PKCE verifier`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)
        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }
        val challenge = bodyOf(mockAPI.takeRequest()).getString("code_challenge")
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.confirmTotp("123456").await()
        mockAPI.takeRequest()
        val exchange = bodyOf(mockAPI.takeRequest())

        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
        assertThat(s256(exchange.getString("code_verifier")), `is`(challenge))
    }

    @Test
    public fun `confirmTotp sends the code as it is`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)
        mockAPI.willReturnRecoverable("invalid_code", EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)
        assertEmbeddedErrorSuspending { client.confirmTotp("0012").await() }
        assertThat(bodyOf(mockAPI.takeRequest()).getString("otp"), `is`("0012"))
        mockAPI.willReturnRecoverable("invalid_code", EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)

        assertEmbeddedErrorSuspending { client.confirmTotp("12 34").await() }

        assertThat(bodyOf(mockAPI.takeRequest()).getString("otp"), `is`("12 34"))
    }

    @Test
    public fun `a wrong TOTP code re-offers ConfirmTotp with INVALID_CODE`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)
        mockAPI.willReturnRecoverable("invalid_code", EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)

        val error = assertEmbeddedErrorSuspending { client.confirmTotp("000000").await() }

        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_CODE))
        assertThat(error.nextActions[0], instanceOf(NextAction.ConfirmTotp::class.java))
    }

    @Test
    public fun `too many wrong TOTP codes end the flow`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)
        mockAPI.willReturnTooManyWrongOtpAttempts()

        val error = assertEmbeddedErrorSuspending { client.confirmTotp("000000").await() }
        mockAPI.takeRequest()

        assertThat(error.error, `is`(EmbeddedAuthError.TooManyWrongOtpAttempts))
        val next = assertEmbeddedErrorSuspending { client.confirmTotp("000000").await() }
        assertThat(next.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `unknown_error during TOTP confirmation keeps the flow open`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)
        mockAPI.willReturnRecoverable("unknown_error", EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)

        val error = assertEmbeddedErrorSuspending { client.confirmTotp("123456").await() }
        mockAPI.takeRequest()
        mockAPI.willReturnRecoverable("unknown_error", EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)
        assertEmbeddedErrorSuspending { client.confirmTotp("123456").await() }

        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.NONE))
        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `a confirmed first enrollment can offer only EnrollRecoveryCode`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_ENROLL_RECOVERY_CODE)

        val error = assertEmbeddedErrorSuspending { client.confirmTotp("123456").await() }

        assertThat(error.nextActions, `is`(listOf<NextAction>(NextAction.EnrollRecoveryCode)))
    }

    @Test
    public fun `enrollPhone POSTs the phone and the text delivery method`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_SMS_MASKED, EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)

        assertEmbeddedErrorSuspending { client.enrollPhone("+15550100000", PhoneDeliveryMethod.TEXT).await() }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.keys().asSequence().toSet(), `is`(setOf("auth_session", "action", "client_id", "phone", "delivery_method")))
        assertThat(body.getString("action"), `is`("action:enroll:phone:v1"))
        assertThat(body.getString("phone"), `is`("+15550100000"))
        assertThat(body.getString("delivery_method"), `is`("text"))
    }

    @Test
    public fun `enrollPhone POSTs the voice delivery method`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_SMS_MASKED)

        assertEmbeddedErrorSuspending { client.enrollPhone("+15550100000", PhoneDeliveryMethod.VOICE).await() }

        assertThat(bodyOf(mockAPI.takeRequest()).getString("delivery_method"), `is`("voice"))
    }

    @Test
    public fun `enrollPhone sends the phone number as it is`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_SMS_MASKED)

        assertEmbeddedErrorSuspending { client.enrollPhone("+1 (555) 010-0000", PhoneDeliveryMethod.TEXT).await() }

        assertThat(bodyOf(mockAPI.takeRequest()).getString("phone"), `is`("+1 (555) 010-0000"))
    }

    @Test
    public fun `enrollPhone offers VerifyOtp for the masked number and the enroll actions again`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)
        mockAPI.willReturnContinuationWith(
            EmbeddedAuthMockServer.NEXT_VERIFY_OTP_SMS_MASKED,
            EmbeddedAuthMockServer.NEXT_ENROLL_PHONE,
            EmbeddedAuthMockServer.NEXT_ENROLL_TOTP
        )

        val error = assertEmbeddedErrorSuspending { client.enrollPhone("+15550107890", PhoneDeliveryMethod.TEXT).await() }

        assertThat(error.nextActions[0], `is`<NextAction>(NextAction.VerifyOtp(OtpChannel.SMS, "+1******7890")))
        assertThat(error.nextActions[1], `is`<NextAction>(NextAction.EnrollPhone(listOf(PhoneDeliveryMethod.TEXT, PhoneDeliveryMethod.VOICE))))
        assertThat(error.nextActions[2], `is`<NextAction>(NextAction.EnrollTotp))
    }

    @Test
    public fun `a rejected phone number re-offers EnrollPhone with INVALID_PHONE`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)
        mockAPI.willReturnRecoverable("invalid_phone", EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)

        val error = assertEmbeddedErrorSuspending { client.enrollPhone("123", PhoneDeliveryMethod.TEXT).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnRecoverable("invalid_phone", EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)
        assertEmbeddedErrorSuspending { client.enrollPhone("123", PhoneDeliveryMethod.TEXT).await() }

        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PHONE))
        assertThat(error.nextActions[0], instanceOf(NextAction.EnrollPhone::class.java))
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `the phone message limit re-offers EnrollPhone with TOO_MANY_REQUESTS`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)
        mockAPI.willReturnRecoverable("too_many_requests", EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)

        val error = assertEmbeddedErrorSuspending { client.enrollPhone("+15550100000", PhoneDeliveryMethod.TEXT).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnRecoverable("too_many_requests", EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)
        assertEmbeddedErrorSuspending { client.enrollPhone("+15550100000", PhoneDeliveryMethod.TEXT).await() }

        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.TOO_MANY_REQUESTS))
        assertThat(bodyOf(mockAPI.takeRequest()).getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
    }

    @Test
    public fun `a delivery method the tenant didn't enable ends the flow`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)
        mockAPI.willReturnDeliveryMethodUnavailable()

        val error = assertEmbeddedErrorSuspending { client.enrollPhone("+15550100000", PhoneDeliveryMethod.VOICE).await() }
        mockAPI.takeRequest()

        assertThat(error.error, `is`(EmbeddedAuthError.InvalidRequest))
        val next = assertEmbeddedErrorSuspending { client.enrollPhone("+15550100000", PhoneDeliveryMethod.TEXT).await() }
        assertThat(next.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `the phone code is confirmed with verifyOtp of type OOB`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_SMS_MASKED)
        assertEmbeddedErrorSuspending { client.enrollPhone("+15550107890", PhoneDeliveryMethod.TEXT).await() }
        mockAPI.takeRequest()
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.verifyOtp("123456", OtpType.OOB).await()

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("type"), `is`("oob"))
        assertThat(body.getString("otp"), `is`("123456"))
        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
    }

    @Test
    public fun `a wrong phone enrollment code re-offers VerifyOtp with INVALID_CODE`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_SMS_MASKED)
        mockAPI.willReturnRecoverable("invalid_code", EmbeddedAuthMockServer.NEXT_VERIFY_OTP_SMS_MASKED)

        val error = assertEmbeddedErrorSuspending { client.verifyOtp("000000", OtpType.OOB).await() }

        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_CODE))
        assertThat(error.nextActions[0], instanceOf(NextAction.VerifyOtp::class.java))
    }

    @Test
    public fun `enrollPush POSTs only the enroll action`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_PUSH)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OOB_ENROLLMENT)

        assertEmbeddedErrorSuspending { client.enrollPush().await() }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.keys().asSequence().toSet(), `is`(setOf("auth_session", "action", "client_id")))
        assertThat(body.getString("action"), `is`("action:enroll:push:v1"))
    }

    @Test
    public fun `enrollPush offers VerifyOob with the enrollment uri`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_PUSH)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OOB_ENROLLMENT)

        val error = assertEmbeddedErrorSuspending { client.enrollPush().await() }

        assertThat(error.nextActions[0], `is`<NextAction>(NextAction.VerifyOob(5000, EmbeddedAuthMockServer.PUSH_ENROLLMENT_URI)))
    }

    @Test
    public fun `a pending push enrollment keeps the uri on the next poll`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_VERIFY_OOB_ENROLLMENT)
        mockAPI.willReturnRecoverable("authorization_pending", EmbeddedAuthMockServer.NEXT_VERIFY_OOB_ENROLLMENT)

        val error = assertEmbeddedErrorSuspending { client.verifyOob().await() }

        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.AUTHORIZATION_PENDING))
        val poll = error.nextActions[0] as NextAction.VerifyOob
        assertThat(poll.uri, `is`(EmbeddedAuthMockServer.PUSH_ENROLLMENT_URI))
    }

    @Test
    public fun `an expired push enrollment re-offers EnrollPush with ENROLLMENT_EXPIRED`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_VERIFY_OOB_ENROLLMENT)
        mockAPI.willReturnRecoverable("enrollment_expired", EmbeddedAuthMockServer.NEXT_ENROLL_PUSH)

        val error = assertEmbeddedErrorSuspending { client.verifyOob().await() }

        assertThat(error.reason, `is`(EmbeddedAuthError.InsufficientAuthorization.Reason.ENROLLMENT_EXPIRED))
        assertThat(error.nextActions[0], instanceOf(NextAction.EnrollPush::class.java))
    }

    @Test
    public fun `an approved push enrollment returns credentials`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_VERIFY_OOB_ENROLLMENT)
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.verifyOob().await()

        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
    }

    @Test
    public fun `EnrollPush carries the app name and both store links`(): Unit = runTest {
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_ENROLL_PUSH)

        val error = assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        assertThat(
            error.nextActions[0],
            `is`<NextAction>(
                NextAction.EnrollPush(
                    "https://apps.apple.com/app/guardian",
                    "https://play.google.com/store/apps/details?id=com.auth0.guardian",
                    "Auth0 Guardian"
                )
            )
        )
    }

    @Test
    public fun `enrollRecoveryCode POSTs only the enroll action`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_RECOVERY_CODE)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_RECOVERY_CODE)

        assertEmbeddedErrorSuspending { client.enrollRecoveryCode().await() }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.keys().asSequence().toSet(), `is`(setOf("auth_session", "action", "client_id")))
        assertThat(body.getString("action"), `is`("action:enroll:recovery-code:v1"))
    }

    @Test
    public fun `enrollRecoveryCode offers ConfirmRecoveryCode with the new code`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_RECOVERY_CODE)
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_CONFIRM_RECOVERY_CODE)

        val error = assertEmbeddedErrorSuspending { client.enrollRecoveryCode().await() }

        assertThat(error.nextActions, `is`(listOf<NextAction>(NextAction.ConfirmRecoveryCode("NEW-CODE-XYZ"))))
    }

    @Test
    public fun `confirmRecoveryCode completes an enrollment`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_CONFIRM_RECOVERY_CODE)
        mockAPI.willReturnAuthorizeCode()
        mockAPI.willReturnTokens()

        val credentials = client.confirmRecoveryCode().await()

        assertThat(credentials.accessToken, `is`(EmbeddedAuthMockServer.ACCESS_TOKEN))
    }

    @Test
    public fun `a failed recovery-code enrollment ends the flow`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_RECOVERY_CODE)
        mockAPI.willReturnNoNextSteps()

        val error = assertEmbeddedErrorSuspending { client.enrollRecoveryCode().await() }
        mockAPI.takeRequest()

        assertThat(error.error, `is`(EmbeddedAuthError.NoNextSteps))
        val next = assertEmbeddedErrorSuspending { client.enrollRecoveryCode().await() }
        assertThat(next.error, `is`(EmbeddedAuthError.NoActiveSession))
    }

    @Test
    public fun `the user can switch factor while an enrollment is pending`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_TOTP, EmbeddedAuthMockServer.NEXT_ENROLL_PHONE)
        mockAPI.willReturnRecoverable(
            "continue",
            EmbeddedAuthMockServer.NEXT_CONFIRM_TOTP,
            EmbeddedAuthMockServer.NEXT_ENROLL_PHONE
        )
        assertEmbeddedErrorSuspending { client.enrollTotp().await() }
        mockAPI.takeRequest()
        mockAPI.willReturnContinuationWith(EmbeddedAuthMockServer.NEXT_VERIFY_OTP_SMS_MASKED, authSession = "switched-session")

        val error = assertEmbeddedErrorSuspending { client.enrollPhone("+15550107890", PhoneDeliveryMethod.TEXT).await() }

        val body = bodyOf(mockAPI.takeRequest())
        assertThat(body.getString("action"), `is`("action:enroll:phone:v1"))
        assertThat(body.getString("auth_session"), `is`(EmbeddedAuthMockServer.ROTATED_AUTH_SESSION))
        assertThat(error.nextActions[0], instanceOf(NextAction.VerifyOtp::class.java))
    }

    @Test
    public fun `no enrollable factor ends the flow with NoEligibleFactors`(): Unit = runTest {
        mockAPI.willReturnAccessDeniedWith("no_eligible_factors")

        val error = assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }

        assertThat(error.error, `is`(EmbeddedAuthError.NoEligibleFactors))
    }

    @Test
    public fun `a network failure during enrollment keeps the session`(): Unit = runTest {
        reachEnrollment(EmbeddedAuthMockServer.NEXT_ENROLL_TOTP)
        mockAPI.shutdown()

        val error = assertEmbeddedErrorSuspending { client.enrollTotp().await() }
        assertThat(error.error, `is`(EmbeddedAuthError.Network))

        val retry = assertEmbeddedErrorSuspending { client.enrollTotp().await() }
        assertThat(retry.code, not(`is`("no_active_session")))
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────

    private suspend fun reachEnrollment(vararg offer: String) {
        mockAPI.willReturnContinuationWith(*offer)
        assertEmbeddedErrorSuspending { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await() }
        mockAPI.takeRequest()
    }

    private suspend fun firstSignupAction(signupMenu: String): NextAction.Signup {
        mockAPI.willReturnContinuationWith(signupMenu)
        val error = assertEmbeddedErrorSuspending {
            client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).await()
        }
        return error.nextActions[0] as NextAction.Signup
    }

    /** Calls authorize with [firstMenu] as the first set of actions. */
    private fun establishSignupSession(firstMenu: String) {
        mockAPI.willReturnContinuationWith(firstMenu)
        try { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() } catch (_: EmbeddedAuthException) {}
        mockAPI.takeRequest()
    }

    /** Enqueues a continuation and calls authorize to populate [transactionState]. */
    private fun establishSession() {
        mockAPI.willReturnInsufficientAuthorization()
        try { client.authorize(EmbeddedAuthMockServer.AUTHORIZE_CONNECTION).execute() } catch (_: EmbeddedAuthException) {}
        mockAPI.takeRequest()
    }

    private fun assertEmbeddedError(block: () -> Unit): EmbeddedAuthException {
        var error: EmbeddedAuthException? = null
        try { block() } catch (ex: EmbeddedAuthException) { error = ex }
        assertThat("expected EmbeddedAuthException", error, `is`(notNullValue()))
        return error!!
    }

    private suspend fun assertEmbeddedErrorSuspending(block: suspend () -> Unit): EmbeddedAuthException {
        var error: EmbeddedAuthException? = null
        try { block() } catch (ex: EmbeddedAuthException) { error = ex }
        assertThat("expected EmbeddedAuthException", error, `is`(notNullValue()))
        return error!!
    }

    /** Signs up with an email, verifies it, and returns the confirm offer the server answers with. */
    private suspend fun reachConfirm(confirmOffer: String): NextAction.ConfirmSignup {
        establishSignupSession(EmbeddedAuthMockServer.NEXT_SIGNUP_EMAIL_PASSWORD_AND_PASSKEY)
        mockAPI.willReturnContinuationWith(confirmOffer)
        val error = assertEmbeddedErrorSuspending { client.verifyOtp("123456", OtpType.OOB).await() }
        mockAPI.takeRequest()
        return error.nextActions[0] as NextAction.ConfirmSignup
    }

    private fun registrationJson(): String =
        """{"id":"credential-id","rawId":"credential-raw-id","type":"public-key","authenticatorAttachment":"platform","clientExtensionResults":{"credProps":{"rk":true}},"response":{"clientDataJSON":"client-data","attestationObject":"attestation","transports":["internal"],"authenticatorData":"authenticator-data","publicKeyAlgorithm":-7,"publicKey":"public-key-bytes"}}"""

    private fun passkeyAssertion(
        attachment: String? = "platform",
        extensions: String? = """{"credProps":{"rk":true}}""",
        userHandle: String? = "user-handle",
        extraTop: String = "",
        extraResponse: String = ""
    ): String = buildString {
        append("""{"id":"credential-id","rawId":"credential-raw-id","type":"public-key"""")
        attachment?.let { append(""","authenticatorAttachment":"$it"""") }
        extensions?.let { append(""","clientExtensionResults":$it""") }
        append(extraTop)
        append(""","response":{"clientDataJSON":"client-data","authenticatorData":"authenticator-data","signature":"the-signature"""")
        userHandle?.let { append(""","userHandle":"$it"""") }
        append(extraResponse)
        append("}}")
    }

    private fun s256(verifier: String): String =
        Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))

    private fun bodyOf(request: RecordedRequest): JSONObject =
        JSONObject(request.body.readUtf8())

    private fun capabilitiesOf(body: JSONObject): List<String> {
        val array = body.getJSONArray("capabilities")
        return List(array.length()) { array.getString(it) }
    }

    private companion object {
        private const val CLIENT_ID = "CLIENT_ID"
        private val PKCE_PATTERN = Regex("^[A-Za-z0-9\\-._~]{43,128}$")
    }
}

/** Extracts nextActions from an InsufficientAuthorization error for concise assertions. */
private val EmbeddedAuthException.nextActions: List<NextAction>
    get() = (error as EmbeddedAuthError.InsufficientAuthorization).nextActions

private val EmbeddedAuthException.reason: EmbeddedAuthError.InsufficientAuthorization.Reason
    get() = (error as EmbeddedAuthError.InsufficientAuthorization).reason
