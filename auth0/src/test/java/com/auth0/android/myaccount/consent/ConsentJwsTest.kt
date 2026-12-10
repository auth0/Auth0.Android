package com.auth0.android.myaccount.consent

import com.auth0.android.myaccount.consent.ConsentFixtures.base64UrlDecode
import com.google.gson.JsonParser
import org.hamcrest.MatcherAssert.assertThat
import org.hamcrest.Matchers
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.security.Signature
import java.security.interfaces.ECPublicKey

@RunWith(RobolectricTestRunner::class)
public class ConsentJwsTest {

    @Test
    public fun `payload keeps the raw authorization_details, consent_id and created_at`() {
        val payload = String(ConsentJws.payload(ConsentFixtures.consent()), Charsets.UTF_8)

        assertThat(
            payload,
            Matchers.`is`(
                """{"authorization_details":[{"type":"payment","amount":2500,"rate":1.50,"memo":null,""" +
                        """"payee":{"name":"Zoë </script> & Co","url":"https://example.com/a/b"}}],""" +
                        """"consent_id":"cns_123","created_at":"2026-12-01T10:00:00.123Z"}"""
            )
        )
    }

    @Test
    public fun `payload is rejected for consents without authorization_details`() {
        val missing = assertThrows(ConsentSigningException::class.java) {
            ConsentJws.payload(ConsentFixtures.consentWith(null))
        }
        val empty = assertThrows(ConsentSigningException::class.java) {
            ConsentJws.payload(ConsentFixtures.consentWith("[]"))
        }

        assertThat(missing, Matchers.`is`(ConsentSigningException.NOT_A_RICH_CONSENT))
        assertThat(empty, Matchers.`is`(ConsentSigningException.NOT_A_RICH_CONSENT))
    }

    @Test
    public fun `signingInput encodes the ES256 header with the kid`() {
        val input = ConsentJws.signingInput("csk_1", "{}".toByteArray())
        val (header, payload) = input.split(".")

        assertThat(String(base64UrlDecode(header)), Matchers.`is`("""{"alg":"ES256","kid":"csk_1"}"""))
        assertThat(String(base64UrlDecode(payload)), Matchers.`is`("{}"))
    }

    @Test
    public fun `a signature over the signing input verifies with the public key`() {
        val keyPair = FakeConsentKeyStore.newKeyPair()
        val input = ConsentJws.signingInput("csk_1", ConsentJws.payload(ConsentFixtures.consent()))
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(keyPair.private)
            update(input.toByteArray())
            sign()
        }

        val jws = ConsentJws.compact(input, ConsentJws.derToRaw(der))

        assertThat(jws.split(".").size, Matchers.`is`(3))
        assertThat(base64UrlDecode(jws.split(".")[2]).size, Matchers.`is`(64))
        assertThat(ConsentFixtures.verifies(jws, keyPair.public), Matchers.`is`(true))
    }

    @Test
    public fun `compact rejects a signature that is not 64 bytes`() {
        val error = assertThrows(ConsentSigningException::class.java) {
            ConsentJws.compact("a.b", ByteArray(70))
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.SIGNING_FAILED))
    }

    @Test
    public fun `derToRaw rejects malformed DER`() {
        val error = assertThrows(ConsentSigningException::class.java) {
            ConsentJws.derToRaw(byteArrayOf(0x01, 0x02))
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.SIGNING_FAILED))
    }

    @Test
    public fun `jwk has exactly kty, crv, alg, use, x and y with 32-byte coordinates`() {
        val publicKey = FakeConsentKeyStore.newKeyPair().public as ECPublicKey

        val jwk = ConsentJws.jwk(publicKey)

        assertThat(jwk.keys.toList(), Matchers.`is`(listOf("kty", "crv", "alg", "use", "x", "y")))
        assertThat(jwk["kty"], Matchers.`is`("EC"))
        assertThat(jwk["crv"], Matchers.`is`("P-256"))
        assertThat(jwk["alg"], Matchers.`is`("ES256"))
        assertThat(jwk["use"], Matchers.`is`("sig"))
        assertThat(jwk["x"]!!.length, Matchers.`is`(43))
        assertThat(base64UrlDecode(jwk["y"]!!).size, Matchers.`is`(32))
    }

    @Test
    public fun `consent parsing keeps display and raw forms`() {
        val consent = ConsentFixtures.consent()

        assertThat(consent.id, Matchers.`is`("cns_123"))
        assertThat(consent.clientId, Matchers.`is`("client_abc"))
        assertThat(consent.challenge, Matchers.`is`("challenge_xyz"))
        assertThat(consent.createdAt, Matchers.`is`("2026-12-01T10:00:00.123Z"))
        assertThat(consent.requestedDetails.bindingMessage, Matchers.`is`("ABC-123"))
        assertThat(consent.requestedDetails.audience, Matchers.`is`("https://bank.example.com"))
        assertThat(consent.requestedDetails.scope, Matchers.`is`(listOf("read:balance", "transfer")))
        assertThat(consent.requestedDetails.authorizationDetails[0]["amount"], Matchers.`is`(2500.0))
        assertThat(
            consent.rawAuthorizationDetails,
            Matchers.`is`(JsonParser.parseString("""[{"type":"payment","amount":2500,"rate":1.50,"memo":null,"payee":{"name":"Zoë </script> & Co","url":"https://example.com/a/b"}}]"""))
        )
        assertThat(consent.isRichConsent, Matchers.`is`(true))
    }

    @Test
    public fun `consent parsing handles missing optional fields`() {
        val consent = ConsentFixtures.consent(ConsentFixtures.PLAIN_CONSENT_JSON)

        assertThat(consent.challenge, Matchers.nullValue())
        assertThat(consent.requestedDetails.bindingMessage, Matchers.nullValue())
        assertThat(consent.requestedDetails.audience, Matchers.nullValue())
        assertThat(consent.requestedDetails.authorizationDetails, Matchers.empty())
        assertThat(consent.rawAuthorizationDetails, Matchers.nullValue())
        assertThat(consent.isRichConsent, Matchers.`is`(false))
        assertThat(consent.toString(), Matchers.`is`("Consent(id=cns_plain, clientId=client_abc)"))
    }

    @Test
    public fun `consent parsing fails without required fields`() {
        assertThrows(com.google.gson.JsonParseException::class.java) {
            ConsentFixtures.consent("""{"id":"x","requested_details":{}}""")
        }
        assertThrows(com.google.gson.JsonParseException::class.java) {
            ConsentFixtures.consent("""{"id":"x","client_id":"c","created_at":"a","expires_at":"b"}""")
        }
    }
}
