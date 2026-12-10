package com.auth0.android.result

import com.google.gson.JsonDeserializationContext
import com.google.gson.JsonDeserializer
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParseException
import com.google.gson.annotations.JsonAdapter
import com.google.gson.annotations.SerializedName
import java.lang.reflect.Type

/**
 * The result of approving or denying a [Consent].
 *
 * ## Availability
 *
 * This feature is currently in Early Access. It might change before General Availability, and
 * it must be enabled for your tenant.
 */
@JsonAdapter(ConsentDecision.Deserializer::class)
public data class ConsentDecision(
    @SerializedName("consent_id")
    public val consentId: String,
    /** The status. [ConsentDecisionStatus.UNKNOWN] if Auth0 returned a value unknown to this SDK version. */
    @SerializedName("status")
    public val status: ConsentDecisionStatus
) {

    // Maps an unknown or missing status to UNKNOWN instead of leaving a null in a non-null field.
    internal class Deserializer : JsonDeserializer<ConsentDecision> {
        override fun deserialize(
            json: JsonElement,
            typeOfT: Type,
            context: JsonDeserializationContext
        ): ConsentDecision {
            if (!json.isJsonObject) {
                throw JsonParseException("Expected the decision to be an object")
            }
            val jsonObject = json.asJsonObject
            val consentId = jsonObject.stringOrNull("consent_id")
                ?: throw JsonParseException("Missing required field 'consent_id'")
            return ConsentDecision(
                consentId = consentId,
                status = ConsentDecisionStatus.fromValue(jsonObject.stringOrNull("status"))
            )
        }

        private fun JsonObject.stringOrNull(key: String): String? =
            get(key)?.takeIf { it.isJsonPrimitive }?.asString
    }
}

/**
 * The status of a [Consent] after a decision.
 *
 * ## Availability
 *
 * This feature is currently in Early Access. It might change before General Availability, and
 * it must be enabled for your tenant.
 */
public enum class ConsentDecisionStatus(internal val value: String?) {
    /** The consent was approved. */
    APPROVED("approved"),

    /** The consent was denied. */
    DENIED("denied"),

    /** A status this SDK version doesn't know, or no status. Check the consent again with `getConsent`. */
    UNKNOWN(null);

    internal companion object {
        internal fun fromValue(value: String?): ConsentDecisionStatus =
            values().firstOrNull { it.value != null && it.value == value } ?: UNKNOWN
    }
}
