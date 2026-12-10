package com.auth0.android.embedded

import com.auth0.android.Auth0Exception

/**
 * Represents an error raised by Auth0's embedded authentication API.
 *
 * Branch on [error] with an exhaustive `when` to handle each case; read [code], [description],
 * and [statusCode] for diagnostics or to present specific messages.
 */
public class EmbeddedAuthException internal constructor(

    public val code: String,

    public val description: String,

    /** HTTP status code of the response, or `0` when no response was received. */
    public val statusCode: Int = 0,

    /** The typed classification of this error. */
    public val error: EmbeddedAuthError,

    internal val authSession: String? = null,

    /**
     * The error code an Auth0 Action set, or `null`. A post-login deny never sends one; a post-login validation
     * error and a signup deny or validation error can. It is `null` when empty.
     */
    public val customErrorCode: String? = null,

    /**
     * The message an Auth0 Action set with `api.access.deny` or `api.validation.error`, or `null` when it set
     * none or it is empty. It comes with [EmbeddedAuthError.AccessDenied] (description `denied` or
     * `validation_error`) and with [EmbeddedAuthError.InsufficientAuthorization.Reason.VALIDATION_ERROR] at signup.
     * When a post-login Action's `setPrimaryUser` target is missing, blocked or not linked, the flow ends with
     * [EmbeddedAuthError.AccessDenied] (description `denied`) and this holds the reason the server gives instead.
     * Show it to the user; don't log it.
     */
    public val customErrorMessage: String? = null,

    cause: Throwable? = null
) : Auth0Exception(description, cause)
