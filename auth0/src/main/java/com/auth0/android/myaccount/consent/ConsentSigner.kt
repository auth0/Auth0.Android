package com.auth0.android.myaccount.consent

import com.auth0.android.callback.Callback

/**
 * Signs consent decisions with a key the app manages itself, e.g. a key protected by an
 * app-specific PIN. Use it with `MyAccountAPIClient.approveConsent(consent, signer)` when
 * [ConsentSigningKey] doesn't fit.
 *
 * The app owns any UI. The public key must already be registered with Auth0, and [kid] must be
 * the identifier Auth0 returned when it was registered.
 */
public interface ConsentSigner {
    /** The `kid` Auth0 assigned when the public key was registered. */
    public val kid: String

    /**
     * Sign [signingInput] with ES256 (ECDSA P-256 with SHA-256) and return the raw 64-byte
     * `R || S` signature (not DER).
     *
     * With `start()` and `await()` this is called on a background thread; with `execute()`, on
     * the calling thread. Call [callback] exactly once, from any thread:
     * `onSuccess` with the signature, or `onFailure` (e.g. with
     * [ConsentSigningException.USER_CANCELLED]). The SDK ignores any call after the first.
     * To show UI, switch to the main thread yourself.
     *
     * `execute()` only works when [callback] is invoked before this method returns. Otherwise use
     * `start()` or `await()`.
     */
    public fun sign(signingInput: ByteArray, callback: Callback<ByteArray, ConsentSigningException>)
}
