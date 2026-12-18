package com.auth0.android.myaccount.consent

/**
 * How the user must authenticate before a [ConsentSigningKey] can sign a consent.
 *
 * The Android Keystore enforces the protection on every signature.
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
     * No user authentication. A signature made with this key proves which device signed, not
     * that the user approved: any code running in the app process, including third-party
     * libraries, can use the key without the user knowing. On API 28+ the key can't sign while
     * the device is locked, which fails with [ConsentSigningException.SIGNING_FAILED].
     *
     * Prefer [BIOMETRIC] or [DEVICE_CREDENTIAL] when the signature must show the user's approval.
     */
    NONE
}
