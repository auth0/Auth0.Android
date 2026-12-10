package com.auth0.android.myaccount.consent

/**
 * How the user must authenticate before a [ConsentSigningKey] can sign a consent.
 *
 * The Android Keystore enforces the protection on every signature.
 *
 * ## Availability
 *
 * This feature is currently in Early Access. It might change before General Availability, and
 * it must be enabled for your tenant.
 */
public enum class ConsentSigningProtection {
    /**
     * A strong (Class 3) biometric is required for every signature. Enrolling a new biometric
     * permanently invalidates the key.
     */
    BIOMETRIC,

    /**
     * The device PIN, pattern or password is required for every signature. Requires API 30+.
     */
    DEVICE_CREDENTIAL,

    /**
     * No user authentication. The key signs as long as the app can use it.
     */
    NONE
}
