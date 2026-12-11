package com.auth0.sample.embedded

import com.auth0.android.embedded.EmbeddedAuthError
import com.auth0.android.embedded.EmbeddedAuthException
import com.auth0.android.embedded.authorize.NextAction
import com.auth0.android.result.Credentials

/** State of the multi-step embedded `/e/authorize` flow driven by [EmbeddedViewModel]. */
sealed interface AuthorizeUiState {

    /** No flow in progress. */
    data object Idle : AuthorizeUiState

    /** A call is in flight. */
    data object Loading : AuthorizeUiState

    /**
     * Waiting for the user to approve a push notification; the ViewModel is polling.
     * [otherActions] are the alternative factors the server offered, which the user can switch to.
     */
    data class Polling(val otherActions: List<NextAction>) : AuthorizeUiState

    /**
     * The server returned a continuation: these are the steps the user can take next. [reason] says why
     * the previous step did not complete, e.g. a wrong password or code. [customMessage] and [customCode] are the
     * message and the code an Auth0 Action set, when there are any.
     */
    data class ActionsAvailable(
        val actions: List<NextAction>,
        val reason: EmbeddedAuthError.InsufficientAuthorization.Reason = EmbeddedAuthError.InsufficientAuthorization.Reason.NONE,
        val customMessage: String? = null,
        val customCode: String? = null,
    ) : AuthorizeUiState

    /** Terminal success: [verifyOtp][EmbeddedAuthClient.verifyOtp] yielded credentials. */
    data class Authenticated(val credentials: Credentials) : AuthorizeUiState

    /** Terminal failure (access denied, too many attempts, network error, …). */
    data class Failed(val error: EmbeddedAuthException) : AuthorizeUiState

    /** An unexpected non-continuation outcome, shown for diagnostics. */
    data class Message(val text: String) : AuthorizeUiState
}
