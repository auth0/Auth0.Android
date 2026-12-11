package com.auth0.android.embedded.authorize

import com.auth0.android.Auth0Exception
import com.auth0.android.NetworkErrorException
import com.auth0.android.embedded.EmbeddedAuthError
import com.auth0.android.embedded.EmbeddedAuthException
import com.auth0.android.request.ErrorAdapter
import com.auth0.android.request.JsonAdapter
import com.auth0.android.request.internal.GsonAdapter
import com.auth0.android.request.internal.GsonAdapter.Companion.forMap
import com.auth0.android.request.internal.GsonProvider
import com.auth0.android.request.internal.ResponseUtils.isNetworkError
import com.google.gson.Gson
import com.google.gson.ToNumberPolicy
import java.io.IOException
import java.io.Reader

private const val ERROR_KEY = "error"
private const val ERROR_DESCRIPTION_KEY = "error_description"
private const val NEXT_KEY = "next"
private const val AUTH_SESSION_KEY = "auth_session"
private const val CUSTOM_ERROR_CODE_KEY = "custom_error_code"
private const val CUSTOM_ERROR_MESSAGE_KEY = "custom_error_message"
private const val DEFAULT_DESCRIPTION =
    "An error occurred when trying to authenticate with the server."

private const val INSUFFICIENT_AUTHORIZATION = "insufficient_authorization"
private const val ACCESS_DENIED = "access_denied"
private const val TOO_MANY_WRONG_OTP_ATTEMPTS = "too_many_wrong_otp_attempts"
private const val CHALLENGE_EXPIRED = "challenge_expired"
private const val TOO_MANY_REQUESTS = "too_many_requests"
private const val TOO_MANY_ATTEMPTS = "too_many_attempts"
private const val TOO_MANY_LOGINS = "too_many_logins"
private const val IP_BLOCKED = "ip_blocked"
private const val INVALID_CODE = "invalid_code"
private const val INVALID_IDENTIFIER_OR_CODE = "invalid_identifier_or_code"
private const val INVALID_IDENTIFIER_OR_PASSWORD = "invalid_identifier_or_password"
private const val INVALID_PASSKEY = "invalid_passkey"
private const val PASSWORD_REQUIRED = "password_required"
private const val PASSWORD_NOT_ACCEPTED = "password_not_accepted"
private const val INVALID_PASSWORD = "invalid_password"
private const val PASSKEY_REGISTRATION_FAILED = "passkey_registration_failed"
private const val INVALID_PHONE = "invalid_phone"
private const val ENROLLMENT_EXPIRED = "enrollment_expired"
private const val TOO_MANY_RESEND_ATTEMPTS = "too_many_resend_attempts"
private const val INVALID_GRANT = "invalid_grant"
private const val INVALID_REQUEST = "invalid_request"
private const val TOO_MANY_REQUESTS_STATUS = 429
private const val AUTHORIZATION_REJECTED = "authorization_rejected"
private const val NO_ELIGIBLE_FACTORS = "no_eligible_factors"
private const val TOO_MANY_AUTHENTICATORS = "too_many_authenticators"
private const val CONSENT_REQUIRED = "consent_required"
private const val PASSWORD_LEAKED = "password_leaked"
private const val NO_NEXT_STEPS = "no_next_steps"
private const val AUTHORIZATION_PENDING = "authorization_pending"
private const val SLOW_DOWN = "slow_down"
private const val VALIDATION_ERROR = "validation_error"
private const val CUSTOM_FIELDS_MAX_SIZE_EXCEEDED = "custom_fields_max_size_exceeded"

/** Parses the `200` body of `/e/authorize` into the code to exchange for tokens. */
internal fun authorizeCodeAdapter(gson: Gson): JsonAdapter<AuthorizeCode> =
    GsonAdapter(AuthorizeCode::class.java, gson)

/**
 * Translates every embedded-authentication error response into an [EmbeddedAuthException].
 *
 * Whole JSON numbers are read as `Long` rather than `Double`, so the server's objects passed on unchanged,
 * such as [NextAction.VerifyPasskey.requestJson], keep values like `"timeout":900000` instead of `900000.0`.
 */
internal fun embeddedAuthErrorAdapter(): ErrorAdapter<EmbeddedAuthException> {
    val mapAdapter = forMap(
        GsonProvider.gson.newBuilder().setObjectToNumberStrategy(ToNumberPolicy.LONG_OR_DOUBLE).create()
    )
    return object : ErrorAdapter<EmbeddedAuthException> {

        override fun fromRawResponse(
            statusCode: Int,
            bodyText: String,
            headers: Map<String, List<String>>
        ): EmbeddedAuthException {
            return if (bodyText.isBlank()) EmbeddedAuthException(
                Auth0Exception.EMPTY_BODY_ERROR,
                Auth0Exception.EMPTY_RESPONSE_BODY_DESCRIPTION,
                statusCode,
                error = EmbeddedAuthError.Unknown
            ) else EmbeddedAuthException(
                Auth0Exception.NON_JSON_ERROR,
                bodyText,
                statusCode,
                error = EmbeddedAuthError.Unknown
            )
        }

        @Throws(IOException::class)
        override fun fromJsonResponse(
            statusCode: Int,
            reader: Reader
        ): EmbeddedAuthException {
            val values = mapAdapter.fromJson(reader)
            val code = values[ERROR_KEY] as? String ?: Auth0Exception.UNKNOWN_ERROR
            val description = values[ERROR_DESCRIPTION_KEY] as? String ?: DEFAULT_DESCRIPTION
            val authSession = values[AUTH_SESSION_KEY] as? String
            val customErrorCode = (values[CUSTOM_ERROR_CODE_KEY] as? String)?.takeIf { it.isNotEmpty() }
            val customErrorMessage = (values[CUSTOM_ERROR_MESSAGE_KEY] as? String)?.takeIf { it.isNotEmpty() }
            @Suppress("UNCHECKED_CAST")
            val nextRaw = values[NEXT_KEY] as? List<Map<String, Any>> ?: emptyList()

            val error: EmbeddedAuthError = when {
                code == INSUFFICIENT_AUTHORIZATION ->
                    EmbeddedAuthError.InsufficientAuthorization(
                        nextRaw.toNextActions(),
                        insufficientAuthorizationReason(description)
                    )
                code == ACCESS_DENIED && description == TOO_MANY_WRONG_OTP_ATTEMPTS ->
                    EmbeddedAuthError.TooManyWrongOtpAttempts
                code == ACCESS_DENIED && description == TOO_MANY_RESEND_ATTEMPTS ->
                    EmbeddedAuthError.TooManyResendAttempts
                code == ACCESS_DENIED && description == CHALLENGE_EXPIRED ->
                    EmbeddedAuthError.ChallengeExpired
                code == ACCESS_DENIED && description == AUTHORIZATION_REJECTED ->
                    EmbeddedAuthError.AuthorizationRejected
                code == ACCESS_DENIED && description == NO_ELIGIBLE_FACTORS ->
                    EmbeddedAuthError.NoEligibleFactors
                code == ACCESS_DENIED && description == TOO_MANY_AUTHENTICATORS ->
                    EmbeddedAuthError.TooManyAuthenticators
                code == ACCESS_DENIED && description == CONSENT_REQUIRED ->
                    EmbeddedAuthError.ConsentRequired
                code == ACCESS_DENIED && description == PASSWORD_LEAKED ->
                    EmbeddedAuthError.PasswordLeaked
                code == ACCESS_DENIED && description == NO_NEXT_STEPS ->
                    EmbeddedAuthError.NoNextSteps
                code == ACCESS_DENIED ->
                    EmbeddedAuthError.AccessDenied
                statusCode == TOO_MANY_REQUESTS_STATUS && code == TOO_MANY_REQUESTS && description == TOO_MANY_ATTEMPTS ->
                    EmbeddedAuthError.TooManyAttempts
                statusCode == TOO_MANY_REQUESTS_STATUS && code == TOO_MANY_REQUESTS && description == TOO_MANY_LOGINS ->
                    EmbeddedAuthError.TooManyLogins
                statusCode == TOO_MANY_REQUESTS_STATUS && code == TOO_MANY_REQUESTS && description == IP_BLOCKED ->
                    EmbeddedAuthError.IpBlocked
                code == INVALID_GRANT ->
                    EmbeddedAuthError.SessionExpired
                code == INVALID_REQUEST ->
                    EmbeddedAuthError.InvalidRequest
                else ->
                    EmbeddedAuthError.Unknown
            }

            return EmbeddedAuthException(
                code,
                description,
                statusCode,
                error = error,
                authSession = authSession,
                customErrorCode = customErrorCode,
                customErrorMessage = customErrorMessage
            )
        }

        fun insufficientAuthorizationReason(description: String):
                EmbeddedAuthError.InsufficientAuthorization.Reason = when (description) {
            INVALID_CODE -> EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_CODE
            INVALID_IDENTIFIER_OR_CODE ->
                EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_IDENTIFIER_OR_CODE
            INVALID_IDENTIFIER_OR_PASSWORD ->
                EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_IDENTIFIER_OR_PASSWORD
            INVALID_PASSKEY -> EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PASSKEY
            PASSWORD_REQUIRED -> EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_REQUIRED
            PASSWORD_NOT_ACCEPTED -> EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_NOT_ACCEPTED
            INVALID_PASSWORD -> EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PASSWORD
            PASSKEY_REGISTRATION_FAILED -> EmbeddedAuthError.InsufficientAuthorization.Reason.PASSKEY_REGISTRATION_FAILED
            INVALID_PHONE -> EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PHONE
            TOO_MANY_REQUESTS -> EmbeddedAuthError.InsufficientAuthorization.Reason.TOO_MANY_REQUESTS
            ENROLLMENT_EXPIRED -> EmbeddedAuthError.InsufficientAuthorization.Reason.ENROLLMENT_EXPIRED
            VALIDATION_ERROR -> EmbeddedAuthError.InsufficientAuthorization.Reason.VALIDATION_ERROR
            CUSTOM_FIELDS_MAX_SIZE_EXCEEDED ->
                EmbeddedAuthError.InsufficientAuthorization.Reason.CUSTOM_FIELDS_MAX_SIZE_EXCEEDED
            PASSWORD_LEAKED -> EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_LEAKED
            AUTHORIZATION_PENDING ->
                EmbeddedAuthError.InsufficientAuthorization.Reason.AUTHORIZATION_PENDING
            SLOW_DOWN -> EmbeddedAuthError.InsufficientAuthorization.Reason.SLOW_DOWN
            else -> EmbeddedAuthError.InsufficientAuthorization.Reason.NONE
        }

        override fun fromException(cause: Throwable): EmbeddedAuthException {
            return if (isNetworkError(cause)) EmbeddedAuthException(
                Auth0Exception.UNKNOWN_ERROR,
                "Failed to execute the network request",
                error = EmbeddedAuthError.Network,
                cause = NetworkErrorException(cause)
            ) else EmbeddedAuthException(
                Auth0Exception.UNKNOWN_ERROR,
                DEFAULT_DESCRIPTION,
                error = EmbeddedAuthError.Unknown,
                cause = Auth0Exception(DEFAULT_DESCRIPTION, cause)
            )
        }
    }
}
