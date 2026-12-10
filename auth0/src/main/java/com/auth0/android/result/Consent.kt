package com.auth0.android.result

import com.google.gson.JsonArray
import com.google.gson.JsonDeserializationContext
import com.google.gson.JsonDeserializer
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParseException
import com.google.gson.annotations.SerializedName
import com.google.gson.reflect.TypeToken
import java.lang.reflect.Type

/**
 * A consent request for the current user, returned by the My Account API.
 *
 * Show the consent to the user before approving it. To approve with a signature, pass this
 * object back unchanged: the signature covers the exact `authorization_details` and `created_at`
 * the server sent, so only consents parsed by the SDK can be signed.
 *
 * ## Availability
 *
 * This feature is currently in Early Access. It might change before General Availability, and
 * it must be enabled for your tenant.
 */
public class Consent internal constructor(
    /** The consent identifier. */
    public val id: String,
    /** The client the consent is requested for. */
    public val clientId: String,
    /** What the client is asking for. */
    public val requestedDetails: ConsentRequestedDetails,
    /** When the consent was created, as an ISO 8601 string exactly as received. */
    public val createdAt: String,
    /** When the consent expires, as an ISO 8601 string exactly as received. */
    public val expiresAt: String,
    /**
     * The MFA challenge for consents started by a push notification. Pass it to the Guardian SDK
     * to build the `challengeResponse` for approve or deny. `null` otherwise.
     */
    public val challenge: String?,
    /** The `authorization_details` exactly as received, for signing. */
    internal val rawAuthorizationDetails: JsonArray?
) {
    /** Only consents with a non-empty `authorization_details` array are signed. */
    internal val isRichConsent: Boolean
        get() = (rawAuthorizationDetails?.size() ?: 0) > 0

    override fun toString(): String = "Consent(id=$id, clientId=$clientId)"
}

/**
 * The details of a [Consent] request.
 *
 * ## Availability
 *
 * This feature is currently in Early Access. It might change before General Availability, and
 * it must be enabled for your tenant.
 */
public class ConsentRequestedDetails internal constructor(
    /** A message shown on both devices to tie them to the same transaction, if any. */
    public val bindingMessage: String?,
    /** The API the consent is requested for, if any. */
    public val audience: String?,
    /** The requested scopes. Empty if none. */
    public val scope: List<String>,
    /**
     * The RFC 9396 authorization details, for display. Empty for consents without them. JSON
     * numbers are `Double` here; the SDK signs the original values.
     */
    public val authorizationDetails: List<Map<String, Any?>>
)

internal class Consents(
    @SerializedName("consents")
    val consents: List<Consent>
)

/**
 * Builds [Consent] keeping the raw `authorization_details` next to the display-friendly copy.
 */
internal class ConsentDeserializer : JsonDeserializer<Consent> {

    override fun deserialize(
        json: JsonElement,
        typeOfT: Type,
        context: JsonDeserializationContext
    ): Consent {
        val consent = json.asObject("consent")
        val details = consent.get("requested_details").asObject("requested_details")
        val rawAuthorizationDetails = details.get("authorization_details")
            ?.takeIf { it.isJsonArray }
            ?.asJsonArray
        val authorizationDetails: List<Map<String, Any?>> = rawAuthorizationDetails
            ?.map { context.deserialize<Map<String, Any?>>(it, MAP_TYPE) }
            ?: emptyList()
        val scope = details.get("scope")
            ?.takeIf { it.isJsonArray }
            ?.asJsonArray
            ?.map { it.asString }
            ?: emptyList()

        return Consent(
            id = consent.requiredString("id"),
            clientId = consent.requiredString("client_id"),
            requestedDetails = ConsentRequestedDetails(
                bindingMessage = details.optionalString("binding_message"),
                audience = details.optionalString("audience"),
                scope = scope,
                authorizationDetails = authorizationDetails
            ),
            createdAt = consent.requiredString("created_at"),
            expiresAt = consent.requiredString("expires_at"),
            challenge = consent.optionalString("challenge"),
            rawAuthorizationDetails = rawAuthorizationDetails
        )
    }

    private fun JsonElement?.asObject(name: String): JsonObject {
        if (this == null || !isJsonObject) {
            throw JsonParseException("Expected '$name' to be an object")
        }
        return asJsonObject
    }

    private fun JsonObject.requiredString(name: String): String =
        optionalString(name) ?: throw JsonParseException("Missing required field '$name'")

    private fun JsonObject.optionalString(name: String): String? {
        val value = get(name)
        return if (value != null && value.isJsonPrimitive) value.asString else null
    }

    private companion object {
        private val MAP_TYPE: Type = object : TypeToken<Map<String, Any?>>() {}.type
    }
}
