package com.auth0.android.result

import com.google.gson.annotations.SerializedName

/**
 * A consent signing key registered with Auth0, as returned by the list and get endpoints. The
 * server doesn't return the public key here.
 */
public data class ConsentSigningKeyInfo(
    @SerializedName("kid")
    public val kid: String,
    @SerializedName("device_identifier")
    public val deviceIdentifier: String,
    @SerializedName("created_at")
    public val createdAt: String,
    @SerializedName("expires_at")
    public val expiresAt: String
)

/**
 * A consent signing key that was just registered.
 */
public data class RegisteredConsentSigningKey(
    @SerializedName("kid")
    public val kid: String,
    /** The registered public JWK, including the `kid` Auth0 assigned. */
    @SerializedName("jwk")
    public val jwk: Map<String, String>,
    @SerializedName("device_identifier")
    public val deviceIdentifier: String,
    @SerializedName("created_at")
    public val createdAt: String,
    @SerializedName("expires_at")
    public val expiresAt: String
)

internal class ConsentSigningKeys(
    @SerializedName("keys")
    val keys: List<ConsentSigningKeyInfo>
)
