package com.auth0.android.myaccount.consent

import android.content.Context
import android.util.Base64
import com.auth0.android.result.Consent
import com.auth0.android.result.ConsentDeserializer
import com.google.gson.GsonBuilder
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/** Software P-256 keys standing in for the Android Keystore, which Robolectric doesn't have. */
internal class FakeConsentKeyStore : ConsentKeyStore {
    val keys = mutableMapOf<String, KeyPair>()
    val protections = mutableMapOf<String, ConsentSigningProtection>()
    var hardwareBacked = true
    var generateError: ConsentSigningException? = null
    var publicKeyReadable = true

    override fun generate(context: Context, alias: String, protection: ConsentSigningProtection) {
        generateError?.let { throw it }
        keys[alias] = newKeyPair()
        protections[alias] = protection
    }

    override fun contains(alias: String): Boolean = keys.containsKey(alias)

    override fun privateKey(alias: String): PrivateKey? = keys[alias]?.private

    override fun publicKey(alias: String): ECPublicKey? =
        if (publicKeyReadable) keys[alias]?.public as? ECPublicKey else null

    override fun isHardwareBacked(alias: String): Boolean = hardwareBacked

    override fun delete(alias: String) {
        keys.remove(alias)
        protections.remove(alias)
    }

    companion object {
        fun newKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
    }
}

internal object ConsentFixtures {
    /** A mock activity in the given lifecycle state; it can show a prompt when started and not saved. */
    fun activity(
        state: androidx.lifecycle.Lifecycle.State = androidx.lifecycle.Lifecycle.State.RESUMED,
        stateSaved: Boolean = false
    ): androidx.fragment.app.FragmentActivity {
        val lifecycle = org.mockito.kotlin.mock<androidx.lifecycle.Lifecycle>()
        org.mockito.kotlin.whenever(lifecycle.currentState).thenReturn(state)
        val fragmentManager = org.mockito.kotlin.mock<androidx.fragment.app.FragmentManager>()
        org.mockito.kotlin.whenever(fragmentManager.isStateSaved).thenReturn(stateSaved)
        val activity = org.mockito.kotlin.mock<androidx.fragment.app.FragmentActivity>()
        org.mockito.kotlin.whenever(activity.lifecycle).thenReturn(lifecycle)
        org.mockito.kotlin.whenever(activity.supportFragmentManager).thenReturn(fragmentManager)
        return activity
    }

    private val gson = GsonBuilder()
        .registerTypeAdapter(Consent::class.java, ConsentDeserializer())
        .create()

    const val RICH_CONSENT_JSON = """
        {
          "id": "cns_123",
          "client_id": "client_abc",
          "requested_details": {
            "binding_message": "ABC-123",
            "audience": "https://bank.example.com",
            "scope": ["read:balance", "transfer"],
            "authorization_details": [
              {"type": "payment", "amount": 2500, "rate": 1.50, "memo": null,
               "payee": {"name": "Zoë </script> & Co", "url": "https://example.com/a/b"}}
            ]
          },
          "created_at": "2026-12-01T10:00:00.123Z",
          "expires_at": "2099-12-01T10:05:00.000Z",
          "challenge": "challenge_xyz"
        }
    """

    const val PLAIN_CONSENT_JSON = """
        {
          "id": "cns_plain",
          "client_id": "client_abc",
          "requested_details": {"scope": ["openid"]},
          "created_at": "2026-12-01T10:00:00.000Z",
          "expires_at": "2099-12-01T10:05:00.000Z"
        }
    """

    fun consent(json: String = RICH_CONSENT_JSON): Consent = gson.fromJson(json, Consent::class.java)

    fun consentWith(authorizationDetails: String?, expiresAt: String = "2099-12-01T10:05:00.000Z"): Consent {
        val details = authorizationDetails?.let { ""","authorization_details": $it""" } ?: ""
        return consent(
            """{"id":"cns_1","client_id":"c","requested_details":{"scope":[]$details},
               "created_at":"2026-12-01T10:00:00.000Z","expires_at":"$expiresAt"}"""
        )
    }

    /** An unsigned JWT with the given `sub`. */
    fun accessToken(subject: String): String {
        fun encode(json: String) = Base64.encodeToString(
            json.toByteArray(),
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
        return "${encode("""{"alg":"RS256"}""")}.${encode("""{"sub":"$subject"}""")}.sig"
    }

    fun base64UrlDecode(value: String): ByteArray =
        Base64.decode(value, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

    /** Verifies a compact ES256 JWS (raw R || S signature) with [publicKey]. */
    fun verifies(jws: String, publicKey: java.security.PublicKey): Boolean {
        val parts = jws.split(".")
        return Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(publicKey)
            update("${parts[0]}.${parts[1]}".toByteArray(Charsets.UTF_8))
            verify(base64UrlDecode(parts[2]))
        }
    }
}
