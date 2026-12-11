package com.auth0.android.util

import okhttp3.mockwebserver.MockResponse

internal class EmbeddedAuthMockServer : APIMockServer() {

    fun willReturnPlainTextError(): EmbeddedAuthMockServer {
        server.enqueue(
            MockResponse()
                .setResponseCode(500)
                .addHeader("Content-Type", "text/plain")
                .setBody(PLAIN_TEXT_ERROR)
        )
        return this
    }

    fun willReturnJsonError(): EmbeddedAuthMockServer {
        val json = """
            {
              "error": "$ERROR_CODE",
              "error_description": "$ERROR_DESCRIPTION"
            }
        """.trimIndent()
        server.enqueue(responseWithJSON(json, 400))
        return this
    }

    /** The `403 insufficient_authorization` continuation that carries the rotated session and next step. */
    fun willReturnInsufficientAuthorization(
        authSession: String = AUTH_SESSION
    ): EmbeddedAuthMockServer {
        val json = """
            {
              "error": "insufficient_authorization",
              "error_description": "The flow is not complete.",
              "auth_session": "$authSession",
              "next": [
                { "action": "action:verify:otp:v1", "channel": "email", "identifier": "$IDENTIFIER" }
              ]
            }
        """.trimIndent()
        server.enqueue(responseWithJSON(json, 403))
        return this
    }

    fun willReturnContinuationWith(vararg actions: String, authSession: String = AUTH_SESSION): EmbeddedAuthMockServer {
        val actionsJson = actions.joinToString(",\n") { "        $it" }
        val json = """
            {
              "error": "insufficient_authorization",
              "error_description": "The flow is not complete.",
              "auth_session": "$authSession",
              "next": [
$actionsJson
              ]
            }
        """.trimIndent()
        server.enqueue(responseWithJSON(json, 403))
        return this
    }

    fun willReturnAccessDenied(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "access_denied", "error_description": "Access denied." }""", 403))
        return this
    }

    fun willReturnInvalidCode(): EmbeddedAuthMockServer {
        server.enqueue(
            responseWithJSON(
                """{ "error": "insufficient_authorization", "error_description": "invalid_code", "auth_session": "$ROTATED_AUTH_SESSION", "next": [ $NEXT_VERIFY_OTP ] }""",
                403
            )
        )
        return this
    }

    fun willReturnInvalidPassword(): EmbeddedAuthMockServer {
        server.enqueue(
            responseWithJSON(
                """{ "error": "insufficient_authorization", "error_description": "invalid_identifier_or_password", "auth_session": "$ROTATED_AUTH_SESSION", "next": [ $NEXT_VERIFY_PASSWORD ] }""",
                403
            )
        )
        return this
    }

    /** The recoverable `403` after a rejected passkey: rotated session and a fresh passkey offer. */
    fun willReturnInvalidPasskey(): EmbeddedAuthMockServer {
        server.enqueue(
            responseWithJSON(
                """{ "error": "insufficient_authorization", "error_description": "invalid_passkey", "auth_session": "$ROTATED_AUTH_SESSION", "next": [ $NEXT_VERIFY_PASSKEY_FRESH ] }""",
                403
            )
        )
        return this
    }

    /** The recoverable `403` for a signup password problem: rotated session and the confirm action again. */
    fun willReturnSignupPasswordError(description: String, confirm: String = NEXT_CONFIRM_SIGNUP_PASSWORD): EmbeddedAuthMockServer {
        server.enqueue(
            responseWithJSON(
                """{ "error": "insufficient_authorization", "error_description": "$description", "auth_session": "$ROTATED_AUTH_SESSION", "next": [ $confirm ] }""",
                403
            )
        )
        return this
    }

    /** A terminal `403 access_denied` with [description] and an Action's custom error. */
    fun willReturnAccessDeniedWithCustomError(description: String, code: String?, message: String?): EmbeddedAuthMockServer {
        val fields = listOfNotNull(
            code?.let { """"custom_error_code": "$it"""" },
            message?.let { """"custom_error_message": "$it"""" }
        ).joinToString("") { ", $it" }
        server.enqueue(responseWithJSON("""{ "error": "access_denied", "error_description": "$description"$fields }""", 403))
        return this
    }

    /** A terminal `403 access_denied` carrying the raw [customFields] JSON members, to exercise malformed values. */
    fun willReturnAccessDeniedWithRawFields(customFields: String): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "access_denied", "error_description": "denied", $customFields }""", 403))
        return this
    }

    /** A recoverable `403` at signup confirm with [description], a rotated session, [confirm] and an Action's custom error. */
    fun willReturnSignupRecoverableWithCustomError(
        description: String,
        code: String?,
        message: String?,
        confirm: String = NEXT_CONFIRM_SIGNUP_PASSWORD
    ): EmbeddedAuthMockServer {
        val fields = listOfNotNull(
            code?.let { """"custom_error_code": "$it"""" },
            message?.let { """"custom_error_message": "$it"""" }
        ).joinToString("") { ", $it" }
        server.enqueue(
            responseWithJSON(
                """{ "error": "insufficient_authorization", "error_description": "$description", "auth_session": "$ROTATED_AUTH_SESSION", "next": [ $confirm ]$fields }""",
                403
            )
        )
        return this
    }

    /** The terminal `400` for custom fields that are not an object of safe strings. */
    fun willReturnInvalidCustomFields(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "invalid_request", "error_description": "invalid_custom_fields" }""", 400))
        return this
    }

    /** The recoverable `403` after a rejected signup passkey: rotated session and the confirm action again. */
    fun willReturnPasskeyRegistrationFailed(confirm: String = NEXT_CONFIRM_SIGNUP_PASSKEY): EmbeddedAuthMockServer =
        willReturnSignupPasswordError("passkey_registration_failed", confirm)

    fun willReturnTooManyResendAttempts(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "access_denied", "error_description": "too_many_resend_attempts" }""", 403))
        return this
    }

    fun willReturnTooManyWrongOtpAttempts(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "access_denied", "error_description": "too_many_wrong_otp_attempts" }""", 403))
        return this
    }

    fun willReturnChallengeExpired(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "access_denied", "error_description": "challenge_expired" }""", 403))
        return this
    }

    fun willReturnPasswordLeaked(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "access_denied", "error_description": "password_leaked" }""", 403))
        return this
    }

    fun willReturnNoNextSteps(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "access_denied", "error_description": "no_next_steps" }""", 403))
        return this
    }

    fun willReturnInvalidUsernameFormat(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "invalid_request", "error_description": "Invalid username format." }""", 400))
        return this
    }

    /** The `400` the signup confirm step returns when the server can't create the account. */
    fun willReturnAccountNotCreated(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "invalid_request", "error_description": "The account could not be created." }""", 400))
        return this
    }

    fun willReturnTooManyAttempts(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "too_many_requests", "error_description": "too_many_attempts" }""", 429))
        return this
    }

    fun willReturnTooManyLogins(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "too_many_requests", "error_description": "too_many_logins" }""", 429))
        return this
    }

    fun willReturnIpBlocked(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "too_many_requests", "error_description": "ip_blocked" }""", 429))
        return this
    }

    /** An `invalid_grant` returned by `/e/authorize` continuation (expired `auth_session`). */
    fun willReturnInvalidGrant(description: String = "The auth_session has expired."): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "invalid_grant", "error_description": "$description" }""", 400))
        return this
    }

    /** The `200` that ends `/e/authorize`, carrying the code to exchange for tokens. */
    fun willReturnAuthorizeCode(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "authorization_code": "$AUTHORIZATION_CODE" }""", 200))
        return this
    }

    /** A standard token response, including an `id_token`. */
    fun willReturnTokens(): EmbeddedAuthMockServer {
        val json = """
            {
              "access_token": "$ACCESS_TOKEN",
              "id_token": "$ID_TOKEN",
              "token_type": "Bearer",
              "expires_in": 86400,
              "scope": "openid profile email"
            }
        """.trimIndent()
        server.enqueue(responseWithJSON(json, 200))
        return this
    }

    /** A `200` token response missing `id_token` — reproduces the openid-less exchange failure. */
    fun willReturnTokensWithoutIdToken(): EmbeddedAuthMockServer {
        val json = """
            {
              "access_token": "$ACCESS_TOKEN",
              "token_type": "Bearer",
              "expires_in": 86400,
              "scope": "profile email"
            }
        """.trimIndent()
        server.enqueue(responseWithJSON(json, 200))
        return this
    }

    /** A recoverable `403` with [description], a rotated session and [next]. */
    fun willReturnRecoverable(description: String, vararg next: String): EmbeddedAuthMockServer {
        server.enqueue(
            responseWithJSON(
                """{ "error": "insufficient_authorization", "error_description": "$description", "auth_session": "$ROTATED_AUTH_SESSION", "next": [ ${next.joinToString(", ")} ] }""",
                403
            )
        )
        return this
    }

    /** A terminal `403 access_denied` with [description]. */
    fun willReturnAccessDeniedWith(description: String): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "access_denied", "error_description": "$description" }""", 403))
        return this
    }

    /** The terminal `400` when the delivery method sent to `enroll:phone` isn't enabled. */
    fun willReturnDeliveryMethodUnavailable(): EmbeddedAuthMockServer {
        server.enqueue(responseWithJSON("""{ "error": "invalid_request", "error_description": "The requested delivery method is not available." }""", 400))
        return this
    }

    companion object {
        const val AUTHORIZE_CONNECTION = "google-oauth2"
        const val PLAIN_TEXT_ERROR = "Internal Server Error"
        const val ERROR_CODE = "invalid_request"
        const val ERROR_DESCRIPTION = "The connection was not found."
        const val AUTH_SESSION = "auth-session-token"
        const val ROTATED_AUTH_SESSION = "auth-session-token-rotated"

        // Prebuilt action JSON fragments for willReturnContinuationWith().
        const val NEXT_IDENTIFY_EMAIL = """{ "action": "action:identify:email:v1" }"""
        const val NEXT_IDENTIFY_PHONE = """{ "action": "action:identify:phone:v1" }"""
        const val NEXT_IDENTIFY_USERNAME = """{ "action": "action:identify:username:v1" }"""
        const val NEXT_VERIFY_PASSWORD = """{ "action": "action:verify:password:v1" }"""
        const val NEXT_CHALLENGE_EMAIL = """{ "action": "action:challenge:email:v1", "index": 1, "identifier": "jane@example.com" }"""
        const val NEXT_CHALLENGE_PHONE = """{ "action": "action:challenge:phone:v1", "index": 0, "identifier": "+1234567890", "delivery_methods": ["text", "voice"] }"""
        const val NEXT_CHALLENGE_PUSH = """{ "action": "action:challenge:push:v1", "index": 0, "name": "My Phone" }"""
        const val NEXT_VERIFY_OTP = """{ "action": "action:verify:otp:v1", "channel": "email", "identifier": "jane@example.com" }"""
        const val NEXT_VERIFY_OTP_SMS = """{ "action": "action:verify:otp:v1", "channel": "sms", "identifier": "+1234567890" }"""
        const val NEXT_VERIFY_OOB = """{ "action": "action:verify:oob:v1", "poll_in_ms": 5000 }"""
        const val NEXT_VERIFY_RECOVERY_CODE = """{ "action": "action:verify:recovery-code:v1" }"""
        const val NEXT_CONFIRM_RECOVERY_CODE = """{ "action": "action:confirm:recovery-code:v1", "new_code": "NEW-CODE-XYZ" }"""
        const val NEXT_VERIFY_OTP_UNKNOWN_CHANNEL = """{ "action": "action:verify:otp:v1", "channel": "carrier-pigeon", "identifier": "jane@example.com" }"""
        const val NEXT_VERIFY_OTP_NO_CHANNEL = """{ "action": "action:verify:otp:v1", "identifier": "jane@example.com" }"""
        const val NEXT_VERIFY_OTP_MIXED_CASE_CHANNEL = """{ "action": "action:verify:otp:v1", "channel": "SmS", "identifier": "jane@example.com" }"""
        const val NEXT_CHALLENGE_EMAIL_NO_IDENTIFIER = """{ "action": "action:challenge:email:v1", "index": 1 }"""
        const val NEXT_CHALLENGE_EMAIL_NO_INDEX = """{ "action": "action:challenge:email:v1", "identifier": "jane@example.com" }"""
        const val NEXT_SIGNUP_EMAIL_REQUIRED = """{ "action": "action:signup:v1", "identifiers": { "email": { "required": true } } }"""
        const val NEXT_SIGNUP_PHONE_OPTIONAL = """{ "action": "action:signup:v1", "identifiers": { "phone_number": { "required": false } } }"""
        const val NEXT_SIGNUP_EMAIL_AND_PHONE = """{ "action": "action:signup:v1", "identifiers": { "email": { "required": true }, "phone_number": { "required": false } } }"""
        const val NEXT_SIGNUP_UNKNOWN_IDENTIFIER = """{ "action": "action:signup:v1", "identifiers": { "email": { "required": true }, "username": { "required": true } } }"""
        const val NEXT_SIGNUP_NO_IDENTIFIERS = """{ "action": "action:signup:v1" }"""
        const val NEXT_SIGNUP_EMPTY_IDENTIFIERS = """{ "action": "action:signup:v1", "identifiers": {} }"""
        const val NEXT_SIGNUP_NO_REQUIRED = """{ "action": "action:signup:v1", "identifiers": { "email": {} } }"""
        const val NEXT_SIGNUP_PHONE_NO_REQUIRED = """{ "action": "action:signup:v1", "identifiers": { "email": { "required": true }, "phone_number": {} } }"""
        const val NEXT_SIGNUP_EMAIL_NON_BOOLEAN_REQUIRED = """{ "action": "action:signup:v1", "identifiers": { "email": { "required": "true" }, "phone_number": { "required": false } } }"""
        const val NEXT_SIGNUP_EMAIL_PASSWORD_REQUIRED = """{ "action": "action:signup:v1", "identifiers": { "email": { "required": true } }, "authentication_methods": { "password": { "required": true } } }"""
        const val NEXT_SIGNUP_EMAIL_PASSWORD_OPTIONAL = """{ "action": "action:signup:v1", "identifiers": { "email": { "required": true } }, "authentication_methods": { "password": { "required": false } } }"""
        const val NEXT_CONFIRM_SIGNUP_PASSWORD = """{ "action": "action:signup:confirm:v1", "password_complexity_options": { "min_length": 8, "character_types": ["lowercase", "number"] } }"""
        const val NEXT_CONFIRM_SIGNUP = """{ "action": "action:signup:confirm:v1" }"""
        const val NEXT_SIGNUP_EMAIL_PASSKEY_OPTIONAL = """{ "action": "action:signup:v1", "identifiers": { "email": { "required": true } }, "authentication_methods": { "passkey": { "required": false } } }"""
        const val NEXT_SIGNUP_EMAIL_PASSWORD_AND_PASSKEY = """{ "action": "action:signup:v1", "identifiers": { "email": { "required": true } }, "authentication_methods": { "password": { "required": true }, "passkey": { "required": false } } }"""
        const val NEXT_CONFIRM_SIGNUP_PASSKEY = """{ "action": "action:signup:confirm:v1", "authn_params_public_key": { "challenge": "Y3JlYXRl", "rp": { "id": "login.example.com", "name": "login.example.com" }, "user": { "id": "dXNlci1oYW5kbGU", "name": "jane@example.com", "displayName": "jane@example.com" }, "pubKeyCredParams": [ { "type": "public-key", "alg": -8 }, { "type": "public-key", "alg": -7 }, { "type": "public-key", "alg": -257 } ], "authenticatorSelection": { "residentKey": "required", "userVerification": "preferred" }, "timeout": 900000 } }"""
        const val NEXT_CONFIRM_SIGNUP_PASSKEY_FRESH = """{ "action": "action:signup:confirm:v1", "authn_params_public_key": { "challenge": "bmV3LWNoYWxsZW5nZQ", "rp": { "id": "login.example.com", "name": "login.example.com" }, "user": { "id": "dXNlci1oYW5kbGU", "name": "jane@example.com", "displayName": "jane@example.com" }, "pubKeyCredParams": [ { "type": "public-key", "alg": -8 }, { "type": "public-key", "alg": -7 }, { "type": "public-key", "alg": -257 } ], "authenticatorSelection": { "residentKey": "required", "userVerification": "preferred" }, "timeout": 900000 } }"""
        const val NEXT_CONFIRM_SIGNUP_PASSWORD_AND_PASSKEY = """{ "action": "action:signup:confirm:v1", "password_complexity_options": { "min_length": 8, "character_types": ["lowercase", "number"] }, "authn_params_public_key": { "challenge": "Y3JlYXRl", "rp": { "id": "login.example.com", "name": "login.example.com" }, "user": { "id": "dXNlci1oYW5kbGU", "name": "jane@example.com", "displayName": "jane@example.com" }, "pubKeyCredParams": [ { "type": "public-key", "alg": -8 }, { "type": "public-key", "alg": -7 }, { "type": "public-key", "alg": -257 } ], "authenticatorSelection": { "residentKey": "required", "userVerification": "preferred" }, "timeout": 900000 } }"""
        const val NEXT_VERIFY_PASSKEY = """{ "action": "action:verify:passkey:v1", "authn_params_public_key": { "challenge": "Y2hhbGxlbmdl", "timeout": 900000, "userVerification": "preferred", "rpId": "login.example.com" } }"""
        const val NEXT_VERIFY_PASSKEY_FRESH = """{ "action": "action:verify:passkey:v1", "authn_params_public_key": { "challenge": "ZnJlc2g", "timeout": 900000, "userVerification": "preferred", "rpId": "login.example.com" } }"""
        const val NEXT_UNKNOWN = """{ "action": "action:future:unknown:v1" }"""
        const val NEXT_ENROLL_TOTP = """{ "action": "action:enroll:totp:v1" }"""
        const val TOTP_URI = "otpauth://totp/Example:jane%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30"
        const val NEXT_CONFIRM_TOTP = """{ "action": "action:confirm:totp:v1", "uri": "$TOTP_URI" }"""
        const val NEXT_ENROLL_PHONE = """{ "action": "action:enroll:phone:v1", "delivery_methods": ["text", "voice"] }"""
        const val NEXT_VERIFY_OTP_SMS_MASKED = """{ "action": "action:verify:otp:v1", "channel": "sms", "identifier": "+1******7890" }"""
        const val NEXT_ENROLL_PUSH = """{ "action": "action:enroll:push:v1", "app_name": "Auth0 Guardian", "apple_app_link": "https://apps.apple.com/app/guardian", "google_app_link": "https://play.google.com/store/apps/details?id=com.auth0.guardian" }"""
        const val PUSH_ENROLLMENT_URI = "otpauth://totp/Example:jane?enrollment_tx_id=tx-1&base_url=https%3A%2F%2Fexample.guardian.auth0.com"
        const val NEXT_VERIFY_OOB_ENROLLMENT = """{ "action": "action:verify:oob:v1", "poll_in_ms": 5000, "uri": "$PUSH_ENROLLMENT_URI" }"""
        const val NEXT_ENROLL_RECOVERY_CODE = """{ "action": "action:enroll:recovery-code:v1" }"""
        const val IDENTIFIER = "jane@example.com"
        const val AUTHORIZATION_CODE = "the-authorization-code"
        const val ACCESS_TOKEN = "the-access-token"
        const val ID_TOKEN = "the-id-token"
    }
}
