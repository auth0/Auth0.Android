package com.auth0.android.embedded.authorize

/**
 * The enrollment URI of an authenticator app, with the values the SDK reads from it, so apps don't have to
 * parse the URI. They hold personal data and a secret, so apps shouldn't log them.
 *
 * @property uri The `otpauth://` URI to show as a QR code or open with an authenticator app.
 * @property secret The secret from the URI, for manual entry. `null` when the URI doesn't carry it.
 * @property issuer The name of the service, for display. `null` when the URI doesn't carry it.
 * @property accountName The account label, usually the user's email, for display. `null` when the URI
 * doesn't carry it.
 */
@ConsistentCopyVisibility
public data class TotpUri internal constructor(
    public val uri: String,
    public val secret: String?,
    public val issuer: String?,
    public val accountName: String?
) {
    override fun toString(): String =
        "TotpUri(uri='xxxxx', secret=${masked(secret)}, issuer=${masked(issuer)}, accountName=${masked(accountName)})"

    private fun masked(value: String?): String = if (value == null) "null" else "'xxxxx'"
}
