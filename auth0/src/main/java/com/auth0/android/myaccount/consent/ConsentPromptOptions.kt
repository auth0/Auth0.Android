package com.auth0.android.myaccount.consent

/**
 * Text shown in the authentication prompt when a protected [ConsentSigningKey] signs a consent.
 *
 * [negativeButtonText] is only used for [ConsentSigningProtection.BIOMETRIC] keys; the system
 * provides the button for [ConsentSigningProtection.DEVICE_CREDENTIAL] keys.
 *
 * @throws IllegalArgumentException if [title] or [negativeButtonText] is blank, which the
 * system prompt doesn't allow.
 *
 * ## Availability
 *
 * This feature is currently in Early Access. It might change before General Availability, and
 * it must be enabled for your tenant.
 */
public class ConsentPromptOptions @JvmOverloads constructor(
    public val title: String = DEFAULT_TITLE,
    public val subtitle: String? = null,
    public val description: String? = null,
    public val negativeButtonText: String = DEFAULT_NEGATIVE_BUTTON_TEXT
) {
    init {
        require(title.isNotBlank()) { "title must not be blank" }
        require(negativeButtonText.isNotBlank()) { "negativeButtonText must not be blank" }
    }

    private companion object {
        private const val DEFAULT_TITLE = "Confirm your approval"
        private const val DEFAULT_NEGATIVE_BUTTON_TEXT = "Cancel"
    }
}
