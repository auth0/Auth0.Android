package com.auth0.android.myaccount.consent

/**
 * Text shown in the authentication prompt when a protected [ConsentSigningKey] signs a consent.
 *
 * [negativeButtonText] is only used for [ConsentSigningProtection.BIOMETRIC] keys; the system
 * provides the button for [ConsentSigningProtection.DEVICE_CREDENTIAL] keys. When [description]
 * is `null`, the prompt shows the consent's binding message, if it has one. The binding message
 * is set by the client that started the request and isn't signed, so it's only for matching the
 * two devices: show the consent's `authorization_details` in the app before the prompt.
 *
 * @throws IllegalArgumentException if [title] or [negativeButtonText] is blank, which the
 * system prompt doesn't allow.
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

    /** These options, with [text] as the description when none was set. */
    internal fun withDefaultDescription(text: String?): ConsentPromptOptions =
        if (description != null || text.isNullOrBlank()) {
            this
        } else {
            ConsentPromptOptions(title, subtitle, text, negativeButtonText)
        }

    private companion object {
        private const val DEFAULT_TITLE = "Confirm your approval"
        private const val DEFAULT_NEGATIVE_BUTTON_TEXT = "Cancel"
    }
}
