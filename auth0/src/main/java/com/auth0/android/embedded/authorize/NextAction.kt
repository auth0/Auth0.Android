package com.auth0.android.embedded.authorize

import com.auth0.android.embedded.EmbeddedAuthClient
import com.auth0.android.embedded.EmbeddedAuthException
import com.auth0.android.embedded.passkey.PasskeyRegistration
import com.auth0.android.embedded.passkey.PasskeyRequestOptions
import com.auth0.android.embedded.passkey.SignupPasskey

/** One way to continue the embedded authentication flow, as reported on [EmbeddedAuthException.nextActions]. */
public sealed interface NextAction {

    public val capability: EmbeddedCapability

    /** Continue by submitting an email address. Act on it with [EmbeddedAuthClient.identify]. */
    public data object IdentifyEmail : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.IDENTIFY_EMAIL
    }

    /** Continue by submitting a phone number. */
    public data object IdentifyPhone : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.IDENTIFY_PHONE
    }

    /** Continue by submitting a username. Act on it with [EmbeddedAuthClient.identify]. */
    public data object IdentifyUsername : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.IDENTIFY_USERNAME
    }

    /** Continue by verifying the user's password. Act on it with [EmbeddedAuthClient.verifyPassword]. */
    public data object VerifyPassword : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.VERIFY_PASSWORD
    }

    /**
     * Continue by signing in with a passkey. Run the platform's passkey ceremony with [requestJson], then
     * submit the result with [EmbeddedAuthClient.verifyPasskey].
     *
     * [options] exposes the main WebAuthn options. [requestJson] is the complete options object the
     * server sent, ready to use as the request JSON of a Credential Manager `GetPublicKeyCredentialOption`.
     * Use each challenge for one attempt: after a failed attempt the server offers a new [VerifyPasskey]
     * with a fresh one.
     */
    @ConsistentCopyVisibility
    public data class VerifyPasskey internal constructor(
        public val options: PasskeyRequestOptions,
        public val requestJson: String
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.VERIFY_PASSKEY

        override fun toString(): String = "VerifyPasskey(options=$options)"
    }

    /** Continue by requesting an email challenge. Act on it with [EmbeddedAuthClient.challengeEmail]. */
    @ConsistentCopyVisibility
    public data class ChallengeEmail internal constructor(
        public val index: Int,
        public val identifier: String
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.CHALLENGE_EMAIL
    }

    /** Continue by verifying a one-time code. Act on it with [EmbeddedAuthClient.verifyOtp]. */
    @ConsistentCopyVisibility
    public data class VerifyOtp internal constructor(
        public val channel: OtpChannel,
        public val identifier: String?
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.VERIFY_OTP
    }

    /** Continue by challenging a phone factor. Act on it with [EmbeddedAuthClient.challengePhone]. */
    @ConsistentCopyVisibility
    public data class ChallengePhone internal constructor(
        public val index: Int,
        public val identifier: String,
        public val deliveryMethods: List<PhoneDeliveryMethod>,
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.CHALLENGE_PHONE
    }

    /** Continue by challenging a push notification factor. Act on it with [EmbeddedAuthClient.challengePush]. */
    @ConsistentCopyVisibility
    public data class ChallengePush internal constructor(
        public val index: Int,
        public val name: String,
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.CHALLENGE_PUSH
    }

    /**
     * Continue by verifying an out-of-band (push) notification. Act on it with [EmbeddedAuthClient.verifyOob].
     *
     * [uri] is set only while enrolling push: show it as a QR code for the push app to scan. It is
     * `null` during a push challenge.
     */
    @ConsistentCopyVisibility
    public data class VerifyOob internal constructor(
        public val pollInMs: Int,
        public val uri: String?
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.VERIFY_OOB

        override fun toString(): String = "VerifyOob(pollInMs=$pollInMs, uri=${if (uri == null) "null" else "'xxxxx'"})"
    }

    /** Continue by verifying a recovery code. Act on it with [EmbeddedAuthClient.verifyRecoveryCode]. */
    public data object VerifyRecoveryCode : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.VERIFY_RECOVERY_CODE
    }

    /** Continue by confirming a recovery code after verification or enrollment. Act on it with [EmbeddedAuthClient.confirmRecoveryCode]. */
    @ConsistentCopyVisibility
    public data class ConfirmRecoveryCode internal constructor(
        public val newCode: String,
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.CONFIRM_RECOVERY_CODE

        override fun toString(): String = "ConfirmRecoveryCode(newCode='xxxxx')"
    }

    /**
     * Continue by enrolling an authenticator app (TOTP) as a new MFA factor. Act on it with
     * [EmbeddedAuthClient.enrollTotp].
     */
    public data object EnrollTotp : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.ENROLL_TOTP
    }

    /**
     * Continue by confirming a TOTP enrollment with a code from the authenticator app. Act on it with
     * [EmbeddedAuthClient.confirmTotp].
     *
     * Show [TotpUri.uri] of [totp] as a QR code, or [TotpUri.secret] for manual entry, and label the screen with
     * [TotpUri.issuer] and [TotpUri.accountName].
     *
     * @property totp The enrollment URI and the values the SDK reads from it.
     */
    @ConsistentCopyVisibility
    public data class ConfirmTotp internal constructor(
        public val totp: TotpUri
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.CONFIRM_TOTP

        override fun toString(): String = "ConfirmTotp(totp=$totp)"
    }

    /**
     * Continue by enrolling a phone number as a new MFA factor. Act on it with
     * [EmbeddedAuthClient.enrollPhone], using one of [deliveryMethods].
     */
    @ConsistentCopyVisibility
    public data class EnrollPhone internal constructor(
        public val deliveryMethods: List<PhoneDeliveryMethod>
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.ENROLL_PHONE
    }

    /**
     * Continue by enrolling a push notification app as a new MFA factor. Act on it with
     * [EmbeddedAuthClient.enrollPush].
     *
     * [appleAppLink] and [googleAppLink] are store links to the push app, so the user can install it
     * on any device. [appName] is the display name of that app: Auth0 Guardian, or the custom app the
     * tenant configured. Each of them can be `null`.
     */
    @ConsistentCopyVisibility
    public data class EnrollPush internal constructor(
        public val appleAppLink: String?,
        public val googleAppLink: String?,
        public val appName: String?
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.ENROLL_PUSH
    }

    /**
     * Continue by creating a recovery code after the first MFA enrollment. Act on it with
     * [EmbeddedAuthClient.enrollRecoveryCode]. When it is offered, it is the only next action.
     */
    public data object EnrollRecoveryCode : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.ENROLL_RECOVERY_CODE
    }

    /**
     * Continue by signing up a new user. Act on it with [EmbeddedAuthClient.signup].
     *
     * [identifiers] lists the identifiers the connection collects at signup. [passwordRequirement] says
     * whether the connection collects a password, and [passkeyRequirement] whether it offers to create a
     * passkey. They are the two ways to secure the new account, and the user picks one:
     * see [ConfirmSignup]. Both are set up with [EmbeddedAuthClient.confirmSignup].
     */
    @ConsistentCopyVisibility
    public data class Signup internal constructor(
        public val identifiers: List<SignupIdentifier>,
        public val passwordRequirement: CredentialRequirement,
        public val passkeyRequirement: CredentialRequirement
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.SIGNUP
    }

    /**
     * Continue by creating the new user's account once the required identifiers are verified. Act on
     * it with [EmbeddedAuthClient.confirmSignup].
     *
     * The account is secured with a password or with a passkey, never both. The user picks one of the
     * choices the offer carries:
     *
     * - [password] is `null` when the connection doesn't collect a password. Otherwise the app can ask for
     * one, with [EmbeddedAuthClient.confirmSignup] taking a `String`.
     * - [passkey] is `null` when this offer doesn't include creating a passkey. Otherwise the app can run
     * the platform's passkey creation with [SignupPasskey.requestJson], and finish with
     * [EmbeddedAuthClient.confirmSignup] taking a [PasskeyRegistration].
     *
     * When [SignupPassword.required] is `true`, the user must choose the password or the passkey. When the
     * password is optional, or the connection collects none, the user can also choose neither, with
     * [EmbeddedAuthClient.confirmSignup] and no password. A passkey replaces the password, so the SDK has no
     * way to send both.
     *
     * Each offer decides on its own, so use the latest one and not [Signup.passkeyRequirement], which can
     * differ from it.
     */
    @ConsistentCopyVisibility
    public data class ConfirmSignup internal constructor(
        public val password: SignupPassword?,
        public val passkey: SignupPasskey?
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.CONFIRM_SIGNUP
    }

    /** An action the server offered that this version of the SDK does not model. */
    @ConsistentCopyVisibility
    public data class Unknown internal constructor(
        public val rawAction: String
    ) : NextAction {
        override val capability: EmbeddedCapability = EmbeddedCapability.UNKNOWN
    }
}
