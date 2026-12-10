package com.auth0.android.myaccount.consent

import com.auth0.android.dpop.DPoPUtil
import com.auth0.android.result.Consent
import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.JsonObject
import java.security.SignatureException
import java.security.interfaces.ECPublicKey

/**
 * Builds the signed consent payload, the compact ES256 JWS, and the registration JWK.
 *
 * The payload uses the raw `authorization_details` and `created_at` exactly as the server sent
 * them. There is no client-side canonicalisation: the server verifies the JWS, then compares the
 * JCS (RFC 8785) forms of the payload and its stored record.
 */
internal object ConsentJws {

    private const val RAW_SIGNATURE_LENGTH = 64

    // The shared GsonProvider.gson drops null object members, which would change the payload.
    private val gson: Gson = GsonBuilder().serializeNulls().disableHtmlEscaping().create()

    /**
     * `{"authorization_details": [...], "consent_id": "...", "created_at": "..."}` as UTF-8.
     * Throws [ConsentSigningException.NOT_A_RICH_CONSENT] for consents that must not be signed.
     */
    fun payload(consent: Consent): ByteArray {
        if (!consent.isRichConsent) {
            throw ConsentSigningException.NOT_A_RICH_CONSENT
        }
        val payload = JsonObject().apply {
            add("authorization_details", consent.rawAuthorizationDetails)
            addProperty("consent_id", consent.id)
            addProperty("created_at", consent.createdAt)
        }
        return gson.toJson(payload).toByteArray(Charsets.UTF_8)
    }

    /** `base64url(header) + "." + base64url(payload)` with header `{"alg":"ES256","kid":"..."}`. */
    fun signingInput(kid: String, payload: ByteArray): String {
        val header = JsonObject().apply {
            addProperty("alg", "ES256")
            addProperty("kid", kid)
        }
        val encodedHeader = DPoPUtil.encodeBase64Url(gson.toJson(header).toByteArray(Charsets.UTF_8))
        return "$encodedHeader.${DPoPUtil.encodeBase64Url(payload)}"
    }

    /** The compact JWS from the signing input and a raw 64-byte `R || S` signature. */
    fun compact(signingInput: String, rawSignature: ByteArray): String {
        if (rawSignature.size != RAW_SIGNATURE_LENGTH) {
            throw ConsentSigningException(
                ConsentSigningException.Code.SIGNING_FAILED,
                SignatureException("Expected a 64-byte R || S signature")
            )
        }
        return "$signingInput.${DPoPUtil.encodeBase64Url(rawSignature)}"
    }

    /** Converts a DER-encoded ECDSA signature (as returned by `Signature.sign()`) to `R || S`. */
    fun derToRaw(derSignature: ByteArray): ByteArray {
        return try {
            DPoPUtil.convertDerToRawSignature(derSignature)
        } catch (e: SignatureException) {
            throw ConsentSigningException(ConsentSigningException.Code.SIGNING_FAILED, e)
        } catch (e: IndexOutOfBoundsException) {
            throw ConsentSigningException(ConsentSigningException.Code.SIGNING_FAILED, e)
        }
    }

    /**
     * The public JWK for registration: exactly `kty, crv, alg, use, x, y`. The server rejects
     * any other member, including `kid`. Not shared with DPoP's JWK, which feeds its thumbprint.
     */
    fun jwk(publicKey: ECPublicKey): Map<String, String> {
        val point = publicKey.w
        return linkedMapOf(
            "kty" to "EC",
            "crv" to "P-256",
            "alg" to "ES256",
            "use" to "sig",
            "x" to DPoPUtil.encodeBase64Url(DPoPUtil.padTo32Bytes(point.affineX)),
            "y" to DPoPUtil.encodeBase64Url(DPoPUtil.padTo32Bytes(point.affineY))
        )
    }
}
