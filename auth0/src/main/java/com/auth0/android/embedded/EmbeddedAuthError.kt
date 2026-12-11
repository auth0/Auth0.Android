package com.auth0.android.embedded

import com.auth0.android.embedded.authorize.NextAction

/**
 * The typed classification of an [EmbeddedAuthException].
 *
 */
public sealed interface EmbeddedAuthError {

    /**
     * The flow is not complete and can continue: act on one of [nextActions].
     * Corresponds to `code == "insufficient_authorization"`. [reason] reports why the
     * previous step's input was rejected, when the server says so.
     */
    public data class InsufficientAuthorization(
        public val nextActions: List<NextAction>,
        public val reason: Reason
    ) : EmbeddedAuthError {

        public enum class Reason {
            /**  a plain step-forward continuation. */
            NONE,

            /** The submitted one-time code was invalid. */
            INVALID_CODE,

            /** The identifier or the code was invalid; the server does not say which. */
            INVALID_IDENTIFIER_OR_CODE,

            /** The username or the password was invalid; the server does not say which. */
            INVALID_IDENTIFIER_OR_PASSWORD,

            /** The submitted passkey was rejected. The new [NextAction.VerifyPasskey] carries a fresh challenge. */
            INVALID_PASSKEY,

            /** A password is needed to create the account and none was sent. Retry with one. */
            PASSWORD_REQUIRED,

            /** A password was sent but the connection doesn't collect one. Retry without it. */
            PASSWORD_NOT_ACCEPTED,

            /** The connection's password policy rejected the password. Retry with another one. */
            INVALID_PASSWORD,

            /**
             * The server rejected the passkey created at signup. The new [NextAction.ConfirmSignup] offers new
             * passkey options with a new challenge. Remove the rejected passkey from the device with Credential
             * Manager's `SignalUnknownCredentialRequest`, then create a new passkey from the new options to retry,
             * or finish with a password or, when none is required, without a credential.
             */
            PASSKEY_REGISTRATION_FAILED,

            /** The phone number was rejected while enrolling phone. Enroll again with another number. */
            INVALID_PHONE,

            /** The phone message limit was reached while enrolling phone. Wait before enrolling again. */
            TOO_MANY_REQUESTS,

            /**
             * The push enrollment's QR code expired, or the enrollment was replaced or no longer exists. The new next
             * actions offer enrollment again. Start over with [EmbeddedAuthClient.enrollPush].
             */
            ENROLLMENT_EXPIRED,

            /**
             * A pre-user-registration Action rejected the signup data. Read
             * [EmbeddedAuthException.customErrorMessage], fix the input and call confirmSignup again.
             */
            VALIDATION_ERROR,

            /**
             * The custom signup fields exceeded a server limit. Call confirmSignup again with fewer or shorter
             * fields.
             */
            CUSTOM_FIELDS_MAX_SIZE_EXCEEDED,

            /**
             * The signup password was found in a data breach. Call confirmSignup again with another password.
             */
            PASSWORD_LEAKED,

            /** Authorization is pending (e.g., push notification awaiting user approval). Retry after a delay. */
            AUTHORIZATION_PENDING,

            /** The app polled too fast. Retry after the interval the server returns. */
            SLOW_DOWN
        }
    }

    /** Terminal: too many wrong OTP submissions. Restart the flow. */
    public data object TooManyWrongOtpAttempts : EmbeddedAuthError

    /** Terminal: the limit of verification codes sent to this identifier was reached. Restart the flow. */
    public data object TooManyResendAttempts : EmbeddedAuthError

    /** Terminal: the OTP challenge expired before it was verified. Restart the flow. */
    public data object ChallengeExpired : EmbeddedAuthError

    /**
     * Terminal: access denied for a reason not modelled as its own case.
     * Read [EmbeddedAuthException.description] for specifics. When an Auth0 Action denied the flow (description
     * `denied` or `validation_error`), [EmbeddedAuthException.customErrorMessage] has its message.
     */
    public data object AccessDenied : EmbeddedAuthError

    /** Terminal: rate-limited by attack protection . */
    public data object TooManyAttempts : EmbeddedAuthError

    /** Terminal: rate-limited by same-user-login protection. */
    public data object TooManyLogins : EmbeddedAuthError

    /** Terminal: rate-limited by suspicious-IP throttling for the device's IP address. */
    public data object IpBlocked : EmbeddedAuthError

    /**
     * Terminal: the grant being redeemed is no longer valid. Start a new flow with
     * [EmbeddedAuthClient.authorize].
     */
    public data object SessionExpired : EmbeddedAuthError

    /**
     * Terminal: the request was malformed (`code == "invalid_request"`).Read [EmbeddedAuthException.description] for
     * specifics, fix the request, and start a new flow with [EmbeddedAuthClient.authorize].
     */
    public data object InvalidRequest : EmbeddedAuthError

    /** Terminal: the user rejected or canceled the authorization (e.g., denied a push notification). */
    public data object AuthorizationRejected : EmbeddedAuthError

    /** Terminal: no eligible factors are available for the user. Enroll factors and retry the flow. */
    public data object NoEligibleFactors : EmbeddedAuthError

    /**
     * Terminal: the user already has the maximum number of MFA authenticators, so a new factor can't be enrolled.
     * Start a new flow with [EmbeddedAuthClient.authorize].
     */
    public data object TooManyAuthenticators : EmbeddedAuthError

    /** Terminal: additional consent is required before the flow can proceed. */
    public data object ConsentRequired : EmbeddedAuthError

    /**
     * Terminal: breached password detection blocked the login because the password appears in a
     * data breach. The user must reset their password before starting a new flow.
     */
    public data object PasswordLeaked : EmbeddedAuthError

    /** Terminal: no further action is available to continue authorization. Restart the flow. */
    public data object NoNextSteps : EmbeddedAuthError

    /**
     * The request never reached the server (`cause` is a network error). Retry the step; if the retry
     * fails with [NoActiveSession], the flow had already ended, so start a new one with
     * [EmbeddedAuthClient.authorize].
     */
    public data object Network : EmbeddedAuthError

    /**
     * Client-side guard: the input was rejected before any request was sent, so the flow is unchanged.
     * Read [EmbeddedAuthException.description] for which field was rejected, and retry the step.
     */
    public data object InvalidInput : EmbeddedAuthError

    /** Client-side guard: no flow is in progress. Call [EmbeddedAuthClient.authorize] first. */
    public data object NoActiveSession : EmbeddedAuthError

    /**
     * An error this version of the SDK does not classify. Read [EmbeddedAuthException.code] / [EmbeddedAuthException.description] /
     * [EmbeddedAuthException.statusCode] to diagnose.
     */
    public data object Unknown : EmbeddedAuthError
}
