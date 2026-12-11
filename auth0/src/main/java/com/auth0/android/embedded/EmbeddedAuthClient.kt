package com.auth0.android.embedded

import com.auth0.android.Auth0
import com.auth0.android.Auth0Exception
import com.auth0.android.embedded.authorize.AdvancingRequest
import com.auth0.android.embedded.authorize.AuthorizeCode
import com.auth0.android.embedded.authorize.CredentialRequirement
import com.auth0.android.embedded.authorize.EmbeddedAuthState
import com.auth0.android.embedded.authorize.EmbeddedCapability
import com.auth0.android.embedded.authorize.FailedRequest
import com.auth0.android.embedded.authorize.IdentifierType
import com.auth0.android.embedded.authorize.NextAction
import com.auth0.android.embedded.authorize.OtpType
import com.auth0.android.embedded.authorize.PhoneDeliveryMethod
import com.auth0.android.embedded.authorize.SignupPassword
import com.auth0.android.embedded.authorize.StepRequest
import com.auth0.android.embedded.authorize.TotpUri
import com.auth0.android.embedded.authorize.authorizeCodeAdapter
import com.auth0.android.embedded.authorize.embeddedAuthErrorAdapter
import com.auth0.android.embedded.passkey.InvalidPasskeyResponseException
import com.auth0.android.embedded.passkey.PasskeyAssertion
import com.auth0.android.embedded.passkey.PasskeyRegistration
import com.auth0.android.embedded.passkey.SignupPasskey
import com.auth0.android.embedded.passkey.passkeyAuthnResponse
import com.auth0.android.embedded.passkey.passkeyRegistrationResponse
import com.auth0.android.request.Request
import com.auth0.android.request.internal.GsonAdapter
import com.auth0.android.request.internal.GsonProvider
import com.auth0.android.request.internal.RequestFactory
import com.auth0.android.result.Credentials
import com.auth0.android.util.AlgorithmHelper
import com.google.gson.Gson
import okhttp3.HttpUrl.Companion.toHttpUrl

/**
 * API client for Auth0's embedded authentication API.
 *
 * ```
 * val auth0 = Auth0.getInstance("YOUR_CLIENT_ID", "YOUR_DOMAIN")
 * val client = EmbeddedAuthClient(auth0)
 * ```
 *
 * **Note**
 * Embedded Authorization is currently in [Beta](https://auth0.com/docs/troubleshoot/product-lifecycle/product-release-stages#beta). Please reach out to Auth0 support to get it enabled for your tenant.
 */
public class EmbeddedAuthClient private constructor(
    private val auth0: Auth0,
    private val algorithmHelper: AlgorithmHelper
) {

    public constructor(auth0: Auth0) : this(auth0, AlgorithmHelper())

    /** Used for both `/e/authorize` and the `/oauth/token` exchange. */
    private val factory: RequestFactory<EmbeddedAuthException> =
        RequestFactory(auth0.networkingClient, embeddedAuthErrorAdapter())

    private val gson: Gson = GsonProvider.gson

    private val clientId: String
        get() = auth0.clientId

    @Volatile
    private var transactionState: EmbeddedAuthState? = null

    /**
     * Begins an embedded authorization flow, abandoning any flow already in progress.
     *
     * This call never resolves successfully: the server always answers with a continuation, so the
     * request completes through [EmbeddedAuthException]. Inspect
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] on [EmbeddedAuthException.error]
     * to learn which step to call next. A terminal error is reported on the same failure channel.
     *
     * The flow is protected with PKCE (RFC 7636, `S256`): a new code challenge is sent here, and its
     * verifier is sent when the authorization code is exchanged for tokens.
     *
     * @param connection name of the connection to authenticate against.
     * @param scope space-separated scopes to request. Must include `openid` for the terminal token
     * exchange to return an ID token; defaults to `"openid profile email offline_access"`.
     * @param audience optional API audience to request an access token for.
     * @param capabilities the set of steps this client can handle in the flow. Defaults to every step the
     * SDK models.
     */
    @JvmOverloads
    public fun authorize(
        connection: String,
        scope: String = DEFAULT_SCOPE,
        audience: String? = null,
        capabilities: Set<EmbeddedCapability> = DEFAULT_CAPABILITIES
    ): Request<Void?, EmbeddedAuthException> {
        transactionState = null
        val verifier = algorithmHelper.generateCodeVerifier()
        val challenge = try {
            algorithmHelper.generateCodeChallenge(verifier)
        } catch (e: IllegalStateException) {
            return FailedRequest(
                EmbeddedAuthException(
                    Auth0Exception.UNKNOWN_ERROR,
                    "Failed to create the PKCE code challenge.",
                    error = EmbeddedAuthError.Unknown,
                    cause = e
                )
            )
        }
        val request = factory.post(authorizeUrl)
            .addParameters(buildMap {
                put(CLIENT_ID_KEY, clientId)
                put(CONNECTION_KEY, connection)
                put(SCOPE_KEY, scope)
                audience?.let { put(AUDIENCE_KEY, it) }
                put(CODE_CHALLENGE_KEY, challenge)
                put(CODE_CHALLENGE_METHOD_KEY, CODE_CHALLENGE_METHOD_S256)
            })
            .addParameter(CAPABILITIES_KEY, capabilities.map { it.value })
        return stepping(request) { error -> updateSessionFromFailure(error, verifier) }
    }

    /**
     * Continues the flow by submitting an identifier of the given [type].
     *
     * This call never resolves successfully; it completes through [EmbeddedAuthException] whose
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] carry the next step to call.
     */
    public fun identify(
        identifier: String,
        type: IdentifierType,
    ): Request<Void?, EmbeddedAuthException> = when (type) {
        IdentifierType.EMAIL ->
            continueStep(EmbeddedCapability.IDENTIFY_EMAIL) { addParameter(EMAIL_KEY, identifier) }

        IdentifierType.PHONE ->
            continueStep(EmbeddedCapability.IDENTIFY_PHONE) { addParameter(PHONE_KEY, identifier) }

        IdentifierType.USERNAME ->
            continueStep(EmbeddedCapability.IDENTIFY_USERNAME) { addParameter(USERNAME_KEY, identifier) }
    }

    /**
     * Continues the flow by requesting an email challenge for the authenticator at [index].
     *
     * This call never resolves successfully; it completes through [EmbeddedAuthException] whose
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] carry the next step to call.
     */
    @JvmOverloads
    public fun challengeEmail(index: Int = 0): Request<Void?, EmbeddedAuthException> =
        continueStep(EmbeddedCapability.CHALLENGE_EMAIL) {
            addParameter(INDEX_KEY, index)
        }

    /**
     * Verifies a one-time [code] of the given [type]. This is the terminal step of the flow.
     *
     * On success, it yields the [Credentials]. If the server requires further steps the request
     * completes through [EmbeddedAuthException] instead, with
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] on [EmbeddedAuthException.error].
     *
     * It also confirms a phone enrollment: use [OtpType.OOB]. [OtpType.TOTP] during a phone enrollment ends the
     * flow with [EmbeddedAuthError.InvalidRequest].
     */
    @JvmOverloads
    public fun verifyOtp(
        code: String,
        type: OtpType = OtpType.OOB
    ): Request<Credentials, EmbeddedAuthException> =
        terminalStep(EmbeddedCapability.VERIFY_OTP) {
            addParameter(OTP_KEY, code)
            addParameter(TYPE_KEY, type.value)
        }

    /**
     * Verifies the user's [password]. Completes the flow when no further factor is required.
     *
     * On success, it yields the [Credentials]. If the server requires further steps (for example
     * a second factor) or rejects the password, the request completes through
     * [EmbeddedAuthException] instead, with
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] on [EmbeddedAuthException.error]; a
     * wrong password reports [EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_IDENTIFIER_OR_PASSWORD].
     *
     * A password found in a data breach completes with the terminal
     * [EmbeddedAuthError.PasswordLeaked]
     */
    public fun verifyPassword(password: String): Request<Credentials, EmbeddedAuthException> =
        terminalStep(EmbeddedCapability.VERIFY_PASSWORD) {
            addParameter(PASSWORD_KEY, password)
        }

    /**
     * Signs the user in with a passkey. Completes the flow when no further factor is required.
     *
     * Call it with a [PasskeyAssertion] holding the `authenticationResponseJson` of the credential the
     * platform returned after running the ceremony for [NextAction.VerifyPasskey.requestJson]. Only the
     * fields the server accepts are sent. The passkey must be discoverable, so the response must carry a
     * `userHandle`.
     *
     * On success, it yields the [Credentials]. If the passkey is rejected, the request completes through
     * [EmbeddedAuthException] with [EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PASSKEY]
     * and a new [NextAction.VerifyPasskey] that carries a fresh challenge. If the server requires further
     * steps, [EmbeddedAuthError.InsufficientAuthorization.nextActions] carry them.
     *
     * A response that doesn't match the server's schema completes with [EmbeddedAuthError.InvalidInput]
     * without sending a request; the flow is unchanged.
     */
    public fun verifyPasskey(assertion: PasskeyAssertion): Request<Credentials, EmbeddedAuthException> {
        if (transactionState?.authSession == null) return noActiveSession()
        val authnResponse = try {
            passkeyAuthnResponse(assertion.authenticationResponseJson)
        } catch (e: InvalidPasskeyResponseException) {
            return FailedRequest(
                EmbeddedAuthException(
                    INVALID_INPUT_ERROR,
                    e.message ?: DEFAULT_INVALID_INPUT_DESCRIPTION,
                    error = EmbeddedAuthError.InvalidInput
                )
            )
        }
        return terminalStep(EmbeddedCapability.VERIFY_PASSKEY) {
            addParameter(AUTHN_RESPONSE_KEY, authnResponse)
        }
    }

    /**
     * Continues the flow by requesting a phone challenge for the authenticator at [index].
     *
     * [index] defaults to the first enrolled authenticator (`0`) — the right value when phone is
     * the first factor. As an MFA step-up, echo the [NextAction.ChallengePhone.index] the server
     * offered, since a user may have several phone authenticators enrolled.
     *
     * This call never resolves successfully; it completes through [EmbeddedAuthException] whose
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] carry the next step to call.
     */
    @JvmOverloads
    public fun challengePhone(
        index: Int = 0,
        deliveryMethod: PhoneDeliveryMethod = PhoneDeliveryMethod.TEXT
    ): Request<Void?, EmbeddedAuthException> =
        continueStep(EmbeddedCapability.CHALLENGE_PHONE) {
            addParameter(INDEX_KEY, index)
            addParameter(DELIVERY_METHOD_KEY, deliveryMethod.value)
        }

    /**
     * Continues the flow by requesting a push notification challenge for the authenticator at [index].
     *
     * This call never resolves successfully; it completes through [EmbeddedAuthException] whose
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] will contain a [NextAction.VerifyOob]
     * entry. After receiving that continuation, call [verifyOob] repeatedly, waiting
     * [NextAction.VerifyOob.pollInMs] milliseconds between each call, until the push is approved,
     * rejected, or expires.
     *
     * [index] must be echoed from the [NextAction.ChallengePush.index] the server offered — a user
     * may have several push authenticators enrolled.
     */
    public fun challengePush(index: Int): Request<Void?, EmbeddedAuthException> =
        continueStep(EmbeddedCapability.CHALLENGE_PUSH) {
            addParameter(INDEX_KEY, index)
        }

    /**
     * Performs a single poll to check whether the push notification sent by [challengePush] has
     * been approved.
     *
     * This method performs **one poll per call** — the SDK does not poll automatically. After
     * calling [challengePush], wait [NextAction.VerifyOob.pollInMs] milliseconds, then call this
     * method. On each [EmbeddedAuthError.InsufficientAuthorization] continuation with reason
     * [EmbeddedAuthError.InsufficientAuthorization.Reason.AUTHORIZATION_PENDING] or
     * [EmbeddedAuthError.InsufficientAuthorization.Reason.SLOW_DOWN], read the updated
     * [NextAction.VerifyOob.pollInMs] from [EmbeddedAuthError.InsufficientAuthorization.nextActions],
     * wait that interval, and call this method again.
     *
     * The flow is sequential. Stop polling before calling any other step or starting a new flow
     * with [authorize], and do so between polls — while waiting out the interval — not while a call
     * to this method is in flight. Let an in-flight poll complete first; a poll that completes after
     * another step has started can overwrite that step's session.
     *
     * On approval the server returns an authorization code and this call yields [Credentials].
     * On rejection or expiry the request completes with a terminal [EmbeddedAuthError] such as
     * [EmbeddedAuthError.AuthorizationRejected] or [EmbeddedAuthError.ChallengeExpired].
     *
     * It also completes a push enrollment started by [enrollPush]; while enrolling, [NextAction.VerifyOob.uri] is set.
     * When the enrollment's QR code expires, or the enrollment is replaced or no longer exists, the request completes
     * with [EmbeddedAuthError.InsufficientAuthorization.Reason.ENROLLMENT_EXPIRED] and the next actions offer
     * enrollment again.
     */
    public fun verifyOob(): Request<Credentials, EmbeddedAuthException> =
        terminalStep(EmbeddedCapability.VERIFY_OOB)

    /**
     * Verifies a recovery [code].
     *
     * This call **never** yields [Credentials] directly. The server always responds with a
     * continuation whose [EmbeddedAuthError.InsufficientAuthorization.nextActions] contains a
     * [NextAction.ConfirmRecoveryCode] entry carrying the newly rotated code to display to the
     * user. Call [confirmRecoveryCode] next to acknowledge the new code and complete the flow.
     */
    public fun verifyRecoveryCode(code: String): Request<Void?, EmbeddedAuthException> =
        continueStep(
            EmbeddedCapability.VERIFY_RECOVERY_CODE,
            addPayload = { addParameter(CODE_KEY, code) }
        )

    /**
     * Acknowledges the rotated recovery code returned by [verifyRecoveryCode] and completes
     * the flow.
     *
     * Must only be called after [verifyRecoveryCode] or [enrollRecoveryCode] returns a continuation with a
     * [NextAction.ConfirmRecoveryCode] next action. Display [NextAction.ConfirmRecoveryCode.newCode]
     * to the user before calling this method so they can record their new recovery code.
     *
     * On success, it yields the [Credentials].
     */
    public fun confirmRecoveryCode(): Request<Credentials, EmbeddedAuthException> =
        terminalStep(EmbeddedCapability.CONFIRM_RECOVERY_CODE)

    /**
     * Starts enrolling an authenticator app (TOTP). Call it when [NextAction.EnrollTotp] is offered.
     *
     * This call never resolves successfully. It completes through [EmbeddedAuthException] whose
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] carry [NextAction.ConfirmTotp] first, followed by
     * the enroll actions again so the user can switch factor. Show [TotpUri.uri] of
     * [NextAction.ConfirmTotp.totp] as a QR code, or [TotpUri.secret] for manual entry (label the screen with [TotpUri.issuer] and
     * [TotpUri.accountName]), then call [confirmTotp] with a code from the app.
     *
     * When the user already has the maximum number of authenticators, the request completes with the terminal
     * [EmbeddedAuthError.TooManyAuthenticators].
     */
    public fun enrollTotp(): Request<Void?, EmbeddedAuthException> =
        continueStep(EmbeddedCapability.ENROLL_TOTP)

    /**
     * Confirms a TOTP enrollment with a [code] from the authenticator app. Call it when [NextAction.ConfirmTotp]
     * is offered.
     *
     * On success, it yields the [Credentials]. When the tenant asks for a recovery code after the first
     * enrollment, the request completes through [EmbeddedAuthException] instead, with only
     * [NextAction.EnrollRecoveryCode] in [EmbeddedAuthError.InsufficientAuthorization.nextActions].
     *
     * A wrong code completes with [EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_CODE] and the same
     * next actions; too many wrong codes end the flow with [EmbeddedAuthError.TooManyWrongOtpAttempts]. The SDK
     * sends [code] as it is.
     */
    public fun confirmTotp(code: String): Request<Credentials, EmbeddedAuthException> =
        terminalStep(EmbeddedCapability.CONFIRM_TOTP) { addParameter(OTP_KEY, code) }

    /**
     * Starts enrolling [phone] as an MFA factor. Call it when [NextAction.EnrollPhone] is offered, with a
     * [deliveryMethod] from [NextAction.EnrollPhone.deliveryMethods].
     *
     * This call never resolves successfully. The server sends a code, and the request completes through
     * [EmbeddedAuthException] whose [EmbeddedAuthError.InsufficientAuthorization.nextActions] carry
     * [NextAction.VerifyOtp] for the masked number first, then the enroll actions again. Confirm with
     * [verifyOtp] and [OtpType.OOB].
     *
     * A number the server rejects completes with
     * [EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PHONE], and a reached message limit with
     * [EmbeddedAuthError.InsufficientAuthorization.Reason.TOO_MANY_REQUESTS]; both keep the flow open. A
     * [deliveryMethod] the tenant didn't enable ends the flow with [EmbeddedAuthError.InvalidRequest]. The SDK
     * sends [phone] as it is.
     *
     * When the user already has the maximum number of authenticators, the request completes with the terminal
     * [EmbeddedAuthError.TooManyAuthenticators].
     */
    public fun enrollPhone(phone: String, deliveryMethod: PhoneDeliveryMethod): Request<Void?, EmbeddedAuthException> =
        continueStep(EmbeddedCapability.ENROLL_PHONE) {
            addParameter(PHONE_KEY, phone)
            addParameter(DELIVERY_METHOD_KEY, deliveryMethod.value)
        }

    /**
     * Starts enrolling a push notification app. Call it when [NextAction.EnrollPush] is offered.
     *
     * This call never resolves successfully. It completes through [EmbeddedAuthException] whose
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] carry [NextAction.VerifyOob] with a [NextAction.VerifyOob.uri]
     * to show as a QR code for the push app. Then poll with [verifyOob] as for a push challenge. A poll completes with
     * [EmbeddedAuthError.InsufficientAuthorization.Reason.ENROLLMENT_EXPIRED] when the QR code expired, or the
     * enrollment was replaced or no longer exists; call [enrollPush] again for a new QR code.
     *
     * When the user already has the maximum number of authenticators, the request completes with the terminal
     * [EmbeddedAuthError.TooManyAuthenticators].
     */
    public fun enrollPush(): Request<Void?, EmbeddedAuthException> =
        continueStep(EmbeddedCapability.ENROLL_PUSH)

    /**
     * Creates a recovery code after the first MFA enrollment. Call it when [NextAction.EnrollRecoveryCode] is
     * offered.
     *
     * This call never resolves successfully. It completes through [EmbeddedAuthException] whose
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] carry [NextAction.ConfirmRecoveryCode] with the new
     * code. Show it to the user, then call [confirmRecoveryCode].
     */
    public fun enrollRecoveryCode(): Request<Void?, EmbeddedAuthException> =
        continueStep(EmbeddedCapability.ENROLL_RECOVERY_CODE)

    /**
     * Starts signing up a new user. Call it when [authorize] offered a [NextAction.Signup].
     *
     * This call never resolves successfully; it completes through [EmbeddedAuthException] whose
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] carry the identify step to call next.
     * Verify the identifiers listed in [NextAction.Signup.identifiers] with [identify], the matching
     * challenge, and [verifyOtp], then call [confirmSignup] once a [NextAction.ConfirmSignup] is offered.
     *
     * When signup isn't available for the connection, the request completes with the terminal
     * [EmbeddedAuthError.NoNextSteps].
     */
    public fun signup(): Request<Void?, EmbeddedAuthException> =
        continueStep(EmbeddedCapability.SIGNUP)

    /**
     * Creates the new user's account and completes the flow. Call it when a
     * [NextAction.ConfirmSignup] is offered.
     *
     * The account is secured with a password or with a passkey, never both. This method is the password
     * choice, and also the choice of neither, when the password is optional or the connection collects none.
     * To use a passkey, call the other [confirmSignup].
     *
     * Pass a [password] when [NextAction.ConfirmSignup.password] is not `null`; it must be passed when
     * [SignupPassword.required] is `true`, unless the account is created with a passkey by the other
     * [confirmSignup]. An empty [password] counts as none. It is sent as it is, and the
     * SDK doesn't check it against [SignupPassword.complexity], which is advisory, or against the server's limit of
     * 2048 characters. A longer password is rejected with the terminal [EmbeddedAuthError.InvalidRequest].
     *
     * On success, it yields the [Credentials]. If the server requires further steps the request
     * completes through [EmbeddedAuthException] instead, with
     * [EmbeddedAuthError.InsufficientAuthorization.nextActions] on [EmbeddedAuthException.error].
     *
     * The server decides whether the passed password is right or not. A missing
     * required password completes with [EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_REQUIRED],
     * a password the connection doesn't collect with
     * [EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_NOT_ACCEPTED], a password the
     * connection's policy rejects with [EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PASSWORD], and a
     * password found in a data breach with [EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_LEAKED].
     * Each keeps the flow open, so call again with the right input. This differs from the terminal
     * [EmbeddedAuthError.PasswordLeaked], which blocks a login.
     * If the account can't be created, the request completes with the terminal
     * [EmbeddedAuthError.InvalidRequest]; start a new flow with [authorize].
     *
     * [customFields] are sent to the tenant's pre-user-registration Action. Use string values; keys can't
     * contain control, line-separator or bidirectional characters, and values can't contain the null character,
     * or the flow ends with [EmbeddedAuthError.InvalidRequest]. Too many or too large fields complete with
     * [EmbeddedAuthError.InsufficientAuthorization.Reason.CUSTOM_FIELDS_MAX_SIZE_EXCEEDED]; a rejection by the
     * Action with [EmbeddedAuthError.InsufficientAuthorization.Reason.VALIDATION_ERROR] and
     * [EmbeddedAuthException.customErrorMessage]; a denial ends the flow with [EmbeddedAuthError.AccessDenied].
     * Don't put credentials in custom fields.
     */
    @JvmOverloads
    public fun confirmSignup(
        password: String? = null,
        customFields: Map<String, String> = emptyMap()
    ): Request<Credentials, EmbeddedAuthException> {
        val sentPassword = password?.takeIf { it.isNotEmpty() }
        return terminalStep(EmbeddedCapability.CONFIRM_SIGNUP) {
            if (sentPassword != null) addParameter(PASSWORD_KEY, sentPassword)
            if (customFields.isNotEmpty()) addParameter(CUSTOM_FIELDS_KEY, customFields.toMap())
        }
    }

    /**
     * Creates the new user's account with a passkey, once the required identifiers are verified.
     *
     * The account is secured with a password or with a passkey, never both, and this method is the passkey
     * choice. It satisfies a required password too, so the user can pick it whether the password is required
     * or optional.
     *
     * Call it when [NextAction.ConfirmSignup.passkey] is not `null`, with a [PasskeyRegistration] holding the
     * `registrationResponseJson` the platform returned after creating the passkey for
     * [SignupPasskey.requestJson]. Only the fields the server accepts are sent. A passkey replaces the
     * password, so none is sent with it; to sign up with a password, or with neither, use the other
     * [confirmSignup].
     *
     * On success, it yields the [Credentials]. If the server rejects the passkey, the request completes
     * through [EmbeddedAuthException] with
     * [EmbeddedAuthError.InsufficientAuthorization.Reason.PASSKEY_REGISTRATION_FAILED], and a new
     * [NextAction.ConfirmSignup] with new passkey options and a new challenge. Create a new passkey from them to
     * retry, or finish with a password or, when the password isn't required, without a credential. If the server
     * requires further steps, [EmbeddedAuthError.InsufficientAuthorization.nextActions] carry them. If the account
     * can't be created, the request completes with the terminal error ;
     * start a new flow with [authorize].
     *
     * If the request fails with any error, the passkey already created stays on the device. Remove it with
     * Credential Manager's `SignalUnknownCredentialRequest` before retrying, and create a new passkey for the retry
     * from the latest [NextAction.ConfirmSignup.passkey].
     *
     * A registration that doesn't match the server's schema completes with [EmbeddedAuthError.InvalidInput]
     * without sending a request; the flow is unchanged. With no flow in progress it completes with
     * [EmbeddedAuthError.NoActiveSession].
     *
     * [customFields] are sent to the tenant's pre-user-registration Action. Use string values; keys can't
     * contain control, line-separator or bidirectional characters, and values can't contain the null character,
     * or the flow ends with [EmbeddedAuthError.InvalidRequest]. Too many or too large fields complete with
     * [EmbeddedAuthError.InsufficientAuthorization.Reason.CUSTOM_FIELDS_MAX_SIZE_EXCEEDED]; a rejection by the
     * Action with [EmbeddedAuthError.InsufficientAuthorization.Reason.VALIDATION_ERROR] and
     * [EmbeddedAuthException.customErrorMessage]; a denial ends the flow with [EmbeddedAuthError.AccessDenied].
     * Don't put credentials in custom fields.
     */
    @JvmOverloads
    @JvmName("confirmSignupWithPasskey")
    public fun confirmSignup(
        registration: PasskeyRegistration,
        customFields: Map<String, String> = emptyMap()
    ): Request<Credentials, EmbeddedAuthException> {
        if (transactionState?.authSession == null) return noActiveSession()
        val passkey = try {
            passkeyRegistrationResponse(registration.registrationResponseJson)
        } catch (e: InvalidPasskeyResponseException) {
            return FailedRequest(
                EmbeddedAuthException(
                    INVALID_INPUT_ERROR,
                    e.message ?: DEFAULT_INVALID_INPUT_DESCRIPTION,
                    error = EmbeddedAuthError.InvalidInput
                )
            )
        }
        return terminalStep(EmbeddedCapability.CONFIRM_SIGNUP) {
            addParameter(PASSKEY_KEY, passkey)
            if (customFields.isNotEmpty()) addParameter(CUSTOM_FIELDS_KEY, customFields.toMap())
        }
    }

    private fun continueStep(
        action: EmbeddedCapability,
        addPayload: Request<Void?, EmbeddedAuthException>.() -> Unit = {}
    ): Request<Void?, EmbeddedAuthException> {
        val session = transactionState?.authSession ?: return noActiveSession()
        val request = factory.post(authorizeUrl)
            .addParameters(
                mapOf(
                    AUTH_SESSION_KEY to session,
                    ACTION_KEY to action.value,
                    CLIENT_ID_KEY to clientId
                )
            )
        request.addPayload()
        return stepping(request)
    }

    private fun terminalStep(
        action: EmbeddedCapability,
        addPayload: Request<AuthorizeCode, EmbeddedAuthException>.() -> Unit = {}
    ): Request<Credentials, EmbeddedAuthException> {
        val state = transactionState
        val session = state?.authSession ?: return noActiveSession()
        val request = factory.post(authorizeUrl, authorizeCodeAdapter(gson))
            .addParameters(
                mapOf(
                    AUTH_SESSION_KEY to session,
                    ACTION_KEY to action.value,
                    CLIENT_ID_KEY to clientId
                )
            )
        request.addPayload()
        return advancing(request, state.codeVerifier)
    }

    private fun <T> noActiveSession(): Request<T, EmbeddedAuthException> = FailedRequest<T>(
        EmbeddedAuthException(
            NO_ACTIVE_SESSION_ERROR,
            "No embedded authentication flow is in progress. Call authorize() first.",
            error = EmbeddedAuthError.NoActiveSession
        )
    )

    private fun stepping(
        request: Request<Void?, EmbeddedAuthException>,
        onStepFailure: (EmbeddedAuthException) -> EmbeddedAuthException = { error -> updateSessionFromFailure(error) }
    ): Request<Void?, EmbeddedAuthException> = StepRequest(request, onStepFailure)

    /**
     * Wraps a final step. The verifier is captured here because the session state is cleared as soon as
     * the server issues the authorization code, before the code is exchanged.
     */
    private fun advancing(
        request: Request<AuthorizeCode, EmbeddedAuthException>,
        codeVerifier: String
    ): Request<Credentials, EmbeddedAuthException> = AdvancingRequest(
        authorize = request,
        exchange = { code -> exchange(code, codeVerifier) },
        onStepFailure = { error -> updateSessionFromFailure(error) },
        onFlowComplete = { transactionState = null }
    )

    private fun exchange(
        authorizationCode: String,
        codeVerifier: String
    ): Request<Credentials, EmbeddedAuthException> {
        val url = auth0.getDomainUrl().toHttpUrl().newBuilder()
            .addPathSegment(OAUTH_PATH)
            .addPathSegment(TOKEN_PATH)
            .build()
        return factory.post(url.toString(), GsonAdapter(Credentials::class.java, gson))
            .addParameters(buildMap {
                put(CLIENT_ID_KEY, clientId)
                put(GRANT_TYPE_KEY, GRANT_TYPE_AUTHORIZATION_CODE)
                put(CODE_KEY, authorizationCode)
                put(CODE_VERIFIER_KEY, codeVerifier)
            })
    }

    private val authorizeUrl: String by lazy {
        auth0.getDomainUrl().toHttpUrl().newBuilder()
            .addPathSegment(EMBEDDED_PATH)
            .addPathSegment(AUTHORIZE_PATH)
            .build()
            .toString()
    }

    private fun updateSessionFromFailure(
        error: EmbeddedAuthException,
        authorizeVerifier: String? = null
    ): EmbeddedAuthException {
        if (error.statusCode in 500..599) return error

        return when (val failure = error.error) {
            is EmbeddedAuthError.InsufficientAuthorization -> {
                val session = error.authSession ?: return error
                val announced = failure.nextActions.filterIsInstance<NextAction.Signup>().firstOrNull()?.passwordRequirement
                val requirement = when {
                    failure.reason == EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_REQUIRED ->
                        CredentialRequirement.REQUIRED

                    else -> announced ?: transactionState?.passwordRequirement
                }
                val actions = failure.nextActions.map { action ->
                    if (action is NextAction.ConfirmSignup) action.withRequired(requirement == CredentialRequirement.REQUIRED) else action
                }
                transactionState = authorizeVerifier?.let { EmbeddedAuthState(it, session, requirement) }
                    ?: transactionState?.copy(authSession = session, passwordRequirement = requirement)
                if (actions == failure.nextActions) error else error.withNextActions(actions, failure.reason)
            }

            is EmbeddedAuthError.Network -> error
            else -> {
                transactionState = null
                error
            }
        }
    }

    private fun NextAction.ConfirmSignup.withRequired(required: Boolean): NextAction.ConfirmSignup =
        copy(password = password?.let { SignupPassword(required, it.complexity) })

    private fun EmbeddedAuthException.withNextActions(
        nextActions: List<NextAction>,
        reason: EmbeddedAuthError.InsufficientAuthorization.Reason
    ): EmbeddedAuthException = EmbeddedAuthException(
        code,
        description,
        statusCode,
        error = EmbeddedAuthError.InsufficientAuthorization(nextActions, reason),
        authSession = authSession,
        customErrorCode = customErrorCode,
        customErrorMessage = customErrorMessage,
        cause = cause
    )

    internal companion object {
        @JvmSynthetic
        fun create(auth0: Auth0, algorithmHelper: AlgorithmHelper): EmbeddedAuthClient =
            EmbeddedAuthClient(auth0, algorithmHelper)

        private const val EMBEDDED_PATH = "e"
        private const val AUTHORIZE_PATH = "authorize"
        private const val OAUTH_PATH = "oauth"
        private const val TOKEN_PATH = "token"

        private const val CLIENT_ID_KEY = "client_id"
        private const val CONNECTION_KEY = "connection"
        private const val SCOPE_KEY = "scope"
        private const val AUDIENCE_KEY = "audience"
        private const val CAPABILITIES_KEY = "capabilities"
        private const val AUTH_SESSION_KEY = "auth_session"
        private const val ACTION_KEY = "action"
        private const val EMAIL_KEY = "email"
        private const val PHONE_KEY = "phone"
        private const val USERNAME_KEY = "username"
        private const val CUSTOM_FIELDS_KEY = "custom_fields"
        private const val PASSWORD_KEY = "password"
        private const val AUTHN_RESPONSE_KEY = "authn_response"
        private const val PASSKEY_KEY = "passkey"
        private const val DELIVERY_METHOD_KEY = "delivery_method"
        private const val OTP_KEY = "otp"
        private const val INDEX_KEY = "index"
        private const val TYPE_KEY = "type"
        private const val GRANT_TYPE_KEY = "grant_type"
        private const val CODE_KEY = "code"
        private const val CODE_CHALLENGE_KEY = "code_challenge"
        private const val CODE_CHALLENGE_METHOD_KEY = "code_challenge_method"
        private const val CODE_CHALLENGE_METHOD_S256 = "S256"
        private const val CODE_VERIFIER_KEY = "code_verifier"
        private const val GRANT_TYPE_AUTHORIZATION_CODE = "authorization_code"
        private const val NO_ACTIVE_SESSION_ERROR = "no_active_session"
        private const val INVALID_INPUT_ERROR = "invalid_input"
        private const val DEFAULT_INVALID_INPUT_DESCRIPTION = "The input was rejected."

        private const val DEFAULT_SCOPE = "openid profile email offline_access"

        private val DEFAULT_CAPABILITIES: Set<EmbeddedCapability> = setOf(
            EmbeddedCapability.IDENTIFY_EMAIL,
            EmbeddedCapability.IDENTIFY_PHONE,
            EmbeddedCapability.IDENTIFY_USERNAME,
            EmbeddedCapability.CHALLENGE_EMAIL,
            EmbeddedCapability.CHALLENGE_PHONE,
            EmbeddedCapability.CHALLENGE_PUSH,
            EmbeddedCapability.VERIFY_OTP,
            EmbeddedCapability.VERIFY_PASSWORD,
            EmbeddedCapability.VERIFY_OOB,
            EmbeddedCapability.VERIFY_RECOVERY_CODE,
            EmbeddedCapability.CONFIRM_RECOVERY_CODE,
            EmbeddedCapability.SIGNUP,
            EmbeddedCapability.CONFIRM_SIGNUP,
            EmbeddedCapability.VERIFY_PASSKEY,
            EmbeddedCapability.ENROLL_TOTP,
            EmbeddedCapability.CONFIRM_TOTP,
            EmbeddedCapability.ENROLL_PHONE,
            EmbeddedCapability.ENROLL_PUSH,
            EmbeddedCapability.ENROLL_RECOVERY_CODE
        )
    }

    init {
        factory.setAuth0ClientInfo(auth0.auth0UserAgent.value)
    }
}
