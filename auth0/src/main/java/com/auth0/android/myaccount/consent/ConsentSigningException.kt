package com.auth0.android.myaccount.consent

import com.auth0.android.Auth0Exception

/**
 * A local error raised while creating, loading or using a consent signing key.
 *
 * [ConsentSigningKey.generate], [ConsentSigningKey.load] and [ConsentSigningKey.delete] throw it
 * directly. Inside the My Account consent requests it is delivered as the cause of a
 * [com.auth0.android.myaccount.MyAccountException]; read it with
 * [com.auth0.android.myaccount.MyAccountException.consentSigningError].
 *
 * Compare instances with the companion constants, e.g.
 * `error == ConsentSigningException.USER_CANCELLED`.
 */
public class ConsentSigningException internal constructor(
    internal val code: Code,
    cause: Throwable? = null
) : Auth0Exception(getMessage(code), cause) {

    internal enum class Code {
        HARDWARE_UNAVAILABLE,
        PROTECTION_UNSUPPORTED,
        BIOMETRIC_UNAVAILABLE,
        USER_CANCELLED,
        LOCKED_OUT,
        KEY_NOT_FOUND,
        KEY_ALREADY_EXISTS,
        KEY_ALREADY_REGISTERED,
        REGISTRATION_IN_PROGRESS,
        KEY_NOT_REGISTERED,
        KEY_INVALIDATED,
        KEY_BELONGS_TO_ANOTHER_USER,
        NOT_A_RICH_CONSENT,
        CONSENT_EXPIRED,
        NO_ACTIVITY,
        SDK_NOT_INITIALIZED,
        PROMPT_REQUIRES_ASYNC,
        PROMPT_IN_PROGRESS,
        SIGNING_FAILED
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ConsentSigningException) return false
        return code == other.code
    }

    override fun hashCode(): Int {
        return code.hashCode()
    }

    public companion object {
        /** The device can't create a hardware-backed key, and software keys aren't allowed. */
        @JvmField
        public val HARDWARE_UNAVAILABLE: ConsentSigningException =
            ConsentSigningException(Code.HARDWARE_UNAVAILABLE)

        /** The requested [ConsentSigningProtection] isn't supported on this API level. */
        @JvmField
        public val PROTECTION_UNSUPPORTED: ConsentSigningException =
            ConsentSigningException(Code.PROTECTION_UNSUPPORTED)

        /** The device can't authenticate the user (no hardware, nothing enrolled, no screen lock). */
        @JvmField
        public val BIOMETRIC_UNAVAILABLE: ConsentSigningException =
            ConsentSigningException(Code.BIOMETRIC_UNAVAILABLE)

        /** The user dismissed the authentication prompt. */
        @JvmField
        public val USER_CANCELLED: ConsentSigningException =
            ConsentSigningException(Code.USER_CANCELLED)

        /** Too many failed attempts; the user is locked out of authentication. */
        @JvmField
        public val LOCKED_OUT: ConsentSigningException = ConsentSigningException(Code.LOCKED_OUT)

        /** There is no local key for this label. */
        @JvmField
        public val KEY_NOT_FOUND: ConsentSigningException =
            ConsentSigningException(Code.KEY_NOT_FOUND)

        /** A key already exists for this label. Delete it before generating a new one. */
        @JvmField
        public val KEY_ALREADY_EXISTS: ConsentSigningException =
            ConsentSigningException(Code.KEY_ALREADY_EXISTS)

        /** The key is already registered with Auth0. */
        @JvmField
        public val KEY_ALREADY_REGISTERED: ConsentSigningException =
            ConsentSigningException(Code.KEY_ALREADY_REGISTERED)

        /**
         * A registration of this key is already in progress. Wait for it to finish; don't start
         * another one, which would register a second key with Auth0.
         */
        @JvmField
        public val REGISTRATION_IN_PROGRESS: ConsentSigningException =
            ConsentSigningException(Code.REGISTRATION_IN_PROGRESS)

        /** The key hasn't been registered with Auth0, so it has no `kid`. */
        @JvmField
        public val KEY_NOT_REGISTERED: ConsentSigningException =
            ConsentSigningException(Code.KEY_NOT_REGISTERED)

        /** The key was permanently invalidated, e.g. because a new biometric was enrolled. */
        @JvmField
        public val KEY_INVALIDATED: ConsentSigningException =
            ConsentSigningException(Code.KEY_INVALIDATED)

        /** The key was registered for a different user than the one in the access token. */
        @JvmField
        public val KEY_BELONGS_TO_ANOTHER_USER: ConsentSigningException =
            ConsentSigningException(Code.KEY_BELONGS_TO_ANOTHER_USER)

        /**
         * The consent has no `authorization_details`, so it must not be signed. Approve it with
         * the unsigned `approveConsent(consent)` instead.
         */
        @JvmField
        public val NOT_A_RICH_CONSENT: ConsentSigningException =
            ConsentSigningException(Code.NOT_A_RICH_CONSENT)

        /** The consent has already expired. */
        @JvmField
        public val CONSENT_EXPIRED: ConsentSigningException =
            ConsentSigningException(Code.CONSENT_EXPIRED)

        /**
         * The activity can't show the authentication prompt: it was destroyed, or it isn't in the
         * foreground. Also returned when the activity is destroyed while the prompt is showing,
         * for example on a screen rotation. Nothing was signed, so start the approval again
         * from the visible activity.
         */
        @JvmField
        public val NO_ACTIVITY: ConsentSigningException = ConsentSigningException(Code.NO_ACTIVITY)

        /**
         * A consent API that needs the application context was used before the SDK stored one.
         * Call `Auth0.getInstance(context, ...)` (an overload that takes a `Context`) once at app
         * start.
         */
        @JvmField
        public val SDK_NOT_INITIALIZED: ConsentSigningException =
            ConsentSigningException(Code.SDK_NOT_INITIALIZED)

        /**
         * `execute()` can't show an authentication prompt or wait for a [ConsentSigner] that
         * completes later. Use `start()` or `await()`.
         */
        @JvmField
        public val PROMPT_REQUIRES_ASYNC: ConsentSigningException =
            ConsentSigningException(Code.PROMPT_REQUIRES_ASYNC)

        /**
         * Another authentication prompt is already open on this activity, e.g. from a second tap
         * on Approve. Nothing was signed or sent: wait for the open prompt to finish.
         */
        @JvmField
        public val PROMPT_IN_PROGRESS: ConsentSigningException =
            ConsentSigningException(Code.PROMPT_IN_PROGRESS)

        /** A Keystore or signing operation failed. See [cause] for details. */
        @JvmField
        public val SIGNING_FAILED: ConsentSigningException =
            ConsentSigningException(Code.SIGNING_FAILED)

        private fun getMessage(code: Code): String = when (code) {
            Code.HARDWARE_UNAVAILABLE -> "A hardware-backed key is not available on this device."
            Code.PROTECTION_UNSUPPORTED -> "The requested key protection is not supported on this API level."
            Code.BIOMETRIC_UNAVAILABLE -> "The device can't authenticate the user."
            Code.USER_CANCELLED -> "The user cancelled the authentication prompt."
            Code.LOCKED_OUT -> "The user is locked out after too many failed attempts."
            Code.KEY_NOT_FOUND -> "No consent signing key exists for this label."
            Code.KEY_ALREADY_EXISTS -> "A consent signing key already exists for this label."
            Code.KEY_ALREADY_REGISTERED -> "The consent signing key is already registered."
            Code.REGISTRATION_IN_PROGRESS -> "A registration of this consent signing key is already in progress."
            Code.KEY_NOT_REGISTERED -> "The consent signing key is not registered."
            Code.KEY_INVALIDATED -> "The consent signing key was permanently invalidated."
            Code.KEY_BELONGS_TO_ANOTHER_USER -> "The consent signing key was registered for another user."
            Code.NOT_A_RICH_CONSENT -> "The consent has no authorization_details and must not be signed. Use the unsigned approveConsent."
            Code.CONSENT_EXPIRED -> "The consent has expired."
            Code.NO_ACTIVITY -> "The activity can't show the authentication prompt: it was destroyed or isn't in the foreground."
            Code.SDK_NOT_INITIALIZED -> "The SDK has no application context. Call Auth0.getInstance(context, ...) at app start."
            Code.PROMPT_REQUIRES_ASYNC -> "Signing needs user authentication or completes later, so it can't run from execute(). Use start() or await()."
            Code.PROMPT_IN_PROGRESS -> "Another authentication prompt is already open on this activity."
            Code.SIGNING_FAILED -> "A Keystore or signing operation failed."
        }
    }
}
