package com.auth0.android.myaccount.consent

import android.content.Context
import android.content.pm.ApplicationInfo
import android.security.keystore.KeyProperties
import com.auth0.android.Auth0
import org.robolectric.RuntimeEnvironment
import org.hamcrest.MatcherAssert.assertThat
import org.hamcrest.Matchers
import org.junit.After
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.InvalidAlgorithmParameterException
import java.security.NoSuchAlgorithmException

@RunWith(RobolectricTestRunner::class)
public class ConsentSigningKeyTest {

    private lateinit var context: Context
    private lateinit var keyStore: FakeConsentKeyStore
    private val originalKeyStore = ConsentSigningKey.defaultKeyStore

    @Before
    public fun setUp() {
        context = RuntimeEnvironment.getApplication()
        Auth0.getInstance(context, "CLIENT_ID", "samples.auth0.com")
        keyStore = FakeConsentKeyStore()
        ConsentSigningKey.defaultKeyStore = keyStore
    }

    @After
    public fun tearDown() {
        ConsentSigningKey.defaultKeyStore = originalKeyStore
        Auth0.resetForTesting()
        context.getSharedPreferences(ConsentKeyRegistry.PREFERENCES_NAME, Context.MODE_PRIVATE)
            .edit().clear().commit()
    }

    @Test
    public fun `generate creates a hardware-backed key under a per-label alias`() {
        val key = ConsentSigningKey.generate("bio", ConsentSigningProtection.BIOMETRIC)

        assertThat(key.label, Matchers.`is`("bio"))
        assertThat(key.protection, Matchers.`is`(ConsentSigningProtection.BIOMETRIC))
        assertThat(key.isHardwareBacked, Matchers.`is`(true))
        assertThat(key.kid, Matchers.nullValue())
        assertThat(keyStore.protections["auth0.consent.bio"], Matchers.`is`(ConsentSigningProtection.BIOMETRIC))
    }

    @Test
    public fun `generate fails when the label is already in use`() {
        ConsentSigningKey.generate("bio", ConsentSigningProtection.NONE)

        val error = assertThrows(ConsentSigningException::class.java) {
            ConsentSigningKey.generate("bio", ConsentSigningProtection.NONE)
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.KEY_ALREADY_EXISTS))
    }

    @Test
    @Config(sdk = [29])
    public fun `generate rejects device credential protection below API 30`() {
        val error = assertThrows(ConsentSigningException::class.java) {
            ConsentSigningKey.generate("pin", ConsentSigningProtection.DEVICE_CREDENTIAL)
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.PROTECTION_UNSUPPORTED))
        assertThat(keyStore.keys.isEmpty(), Matchers.`is`(true))
    }

    @Test
    @Config(sdk = [30])
    public fun `generate allows device credential protection on API 30`() {
        val key = ConsentSigningKey.generate("pin", ConsentSigningProtection.DEVICE_CREDENTIAL)
        assertThat(key.protection, Matchers.`is`(ConsentSigningProtection.DEVICE_CREDENTIAL))
    }

    @Test
    public fun `generate deletes a software key and fails when software keys are not allowed`() {
        keyStore.hardwareBacked = false

        val error = assertThrows(ConsentSigningException::class.java) {
            ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.HARDWARE_UNAVAILABLE))
        assertThat(keyStore.keys.isEmpty(), Matchers.`is`(true))
    }

    @Test
    public fun `generate ignores allowSoftwareKey in a release app`() {
        keyStore.hardwareBacked = false
        context.applicationInfo.flags = context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE.inv()

        val error = assertThrows(ConsentSigningException::class.java) {
            ConsentSigningKey.generate("k", ConsentSigningProtection.NONE, true)
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.HARDWARE_UNAVAILABLE))
        assertThat(keyStore.keys.isEmpty(), Matchers.`is`(true))
    }

    @Test
    public fun `generate keeps a software key in a debuggable app when allowed`() {
        keyStore.hardwareBacked = false
        context.applicationInfo.flags = context.applicationInfo.flags or ApplicationInfo.FLAG_DEBUGGABLE

        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE, true)

        assertThat(key.isHardwareBacked, Matchers.`is`(false))
        assertThat(keyStore.keys.containsKey("auth0.consent.k"), Matchers.`is`(true))
    }

    @Test
    public fun `generate surfaces Keystore failures`() {
        keyStore.generateError = ConsentSigningException.SIGNING_FAILED

        val error = assertThrows(ConsentSigningException::class.java) {
            ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.SIGNING_FAILED))
    }

    @Test
    public fun `generate clears stale metadata for the label`() {
        ConsentKeyRegistry.from().saveRegistration("k", "csk_old", "auth0|old")

        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)

        assertThat(key.kid, Matchers.nullValue())
        assertThat(ConsentKeyRegistry.from().labelForKid("csk_old"), Matchers.nullValue())
    }

    @Test
    public fun `load returns the key with its protection and registration`() {
        val generated = ConsentSigningKey.generate("bio", ConsentSigningProtection.BIOMETRIC)
        generated.saveRegistration("csk_1", "auth0|123")

        val loaded = ConsentSigningKey.load("bio")!!

        assertThat(loaded.protection, Matchers.`is`(ConsentSigningProtection.BIOMETRIC))
        assertThat(loaded.kid, Matchers.`is`("csk_1"))
        assertThat(loaded.registeredForAnotherUser("auth0|123"), Matchers.`is`(false))
        assertThat(loaded.registeredForAnotherUser("auth0|456"), Matchers.`is`(true))
        assertThat(loaded.isHardwareBacked, Matchers.`is`(true))
    }

    @Test
    public fun `the registered user ID is stored only as a hash`() {
        ConsentSigningKey.generate("k", ConsentSigningProtection.NONE).saveRegistration("csk_1", "auth0|123")

        val stored = context.getSharedPreferences(ConsentKeyRegistry.PREFERENCES_NAME, Context.MODE_PRIVATE)
            .all.values.map { it.toString() }

        assertThat(stored.none { it.contains("auth0|123") }, Matchers.`is`(true))
        assertThat(ConsentSigningKey.load("k")!!.registeredForAnotherUser("auth0|123"), Matchers.`is`(false))
    }

    @Test
    public fun `load returns null when there is no key or no metadata`() {
        assertThat(ConsentSigningKey.load("missing"), Matchers.nullValue())

        keyStore.generate(context, "auth0.consent.orphan", ConsentSigningProtection.NONE)
        assertThat(ConsentSigningKey.load("orphan"), Matchers.nullValue())
    }

    @Test
    public fun `delete removes the Keystore entry and the metadata`() {
        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        key.saveRegistration("csk_1", "auth0|123")

        ConsentSigningKey.delete("k")

        assertThat(keyStore.keys.isEmpty(), Matchers.`is`(true))
        val registry = ConsentKeyRegistry.from()
        assertThat(registry.kid("k"), Matchers.nullValue())
        assertThat(registry.protection("k"), Matchers.nullValue())
        assertThat(registry.labelForKid("csk_1"), Matchers.nullValue())
    }

    @Test
    public fun `deleteLocalKey removes the key registered under the kid`() {
        ConsentSigningKey.generate("k", ConsentSigningProtection.NONE).saveRegistration("csk_1", "auth0|123")
        ConsentSigningKey.generate("other", ConsentSigningProtection.NONE).saveRegistration("csk_2", "auth0|123")

        ConsentSigningKey.deleteLocalKey("csk_1")

        assertThat(keyStore.keys.keys, Matchers.`is`(setOf("auth0.consent.other")))
        val registry = ConsentKeyRegistry.from()
        assertThat(registry.labelForKid("csk_1"), Matchers.nullValue())
        assertThat(registry.kid("other"), Matchers.`is`("csk_2"))
    }

    @Test
    public fun `deleteLocalKey leaves local keys alone for a kid of another device`() {
        ConsentSigningKey.generate("k", ConsentSigningProtection.NONE).saveRegistration("csk_1", "auth0|123")

        ConsentSigningKey.deleteLocalKey("csk_elsewhere")

        assertThat(keyStore.keys.containsKey("auth0.consent.k"), Matchers.`is`(true))
        assertThat(ConsentKeyRegistry.from().kid("k"), Matchers.`is`("csk_1"))
    }

    @Test
    public fun `deleteLocalKey ignores a stale kid lookup`() {
        ConsentSigningKey.generate("k", ConsentSigningProtection.NONE).saveRegistration("csk_new", "auth0|123")
        // A lookup entry left behind for a kid the label no longer has.
        context.getSharedPreferences(ConsentKeyRegistry.PREFERENCES_NAME, Context.MODE_PRIVATE)
            .edit().putString("kid.csk_old", "k").commit()

        ConsentSigningKey.deleteLocalKey("csk_old")

        assertThat(keyStore.keys.containsKey("auth0.consent.k"), Matchers.`is`(true))
    }

    @Test
    public fun `key APIs fail with SDK_NOT_INITIALIZED before a context is stored`() {
        Auth0.resetForTesting()

        listOf<() -> Unit>(
            { ConsentSigningKey.generate("k", ConsentSigningProtection.NONE) },
            { ConsentSigningKey.load("k") },
            { ConsentSigningKey.delete("k") },
            { ConsentSigningKey.deleteLocalKey("csk_1") }
        ).forEach { call ->
            assertThat(
                assertThrows(ConsentSigningException::class.java) { call() },
                Matchers.`is`(ConsentSigningException.SDK_NOT_INITIALIZED)
            )
        }
        assertThat(keyStore.keys.isEmpty(), Matchers.`is`(true))
    }

    @Test
    public fun `initSignature fails with KEY_NOT_FOUND once the key is gone`() {
        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        keyStore.keys.clear()

        assertThat(
            assertThrows(ConsentSigningException::class.java) { key.initSignature() },
            Matchers.`is`(ConsentSigningException.KEY_NOT_FOUND)
        )
        assertThat(
            assertThrows(ConsentSigningException::class.java) { key.publicJwk() },
            Matchers.`is`(ConsentSigningException.KEY_NOT_FOUND)
        )
    }

    @Test
    public fun `a handle whose key was replaced under the same label can't sign or register`() {
        val stale = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        ConsentSigningKey.delete("k")
        val replacement = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        replacement.saveRegistration("csk_new", "user_1")

        listOf<() -> Unit>(
            { stale.initSignature() },
            { stale.publicJwk() },
            { stale.saveRegistration("csk_old", "user_1") }
        ).forEach { call ->
            assertThat(
                assertThrows(ConsentSigningException::class.java) { call() },
                Matchers.`is`(ConsentSigningException.KEY_NOT_FOUND)
            )
        }
        // The replacement's registration is untouched, and it still works.
        assertThat(replacement.kid, Matchers.`is`("csk_new"))
        replacement.initSignature()
        assertThat(ConsentSigningKey.load("k")!!.kid, Matchers.`is`("csk_new"))
    }

    @Test
    public fun `generate removes the new key when its public key can't be read`() {
        keyStore.publicKeyReadable = false

        val error = assertThrows(ConsentSigningException::class.java) {
            ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        }

        assertThat(error, Matchers.`is`(ConsentSigningException.SIGNING_FAILED))
        assertThat(keyStore.keys.isEmpty(), Matchers.`is`(true))
        keyStore.publicKeyReadable = true
        ConsentSigningKey.generate("k", ConsentSigningProtection.NONE) // the label is usable again
    }

    @Test
    public fun `only one registration of a key can be in progress`() {
        val key = ConsentSigningKey.generate("k", ConsentSigningProtection.NONE)
        key.beginRegistration()

        assertThat(
            assertThrows(ConsentSigningException::class.java) { key.beginRegistration() },
            Matchers.`is`(ConsentSigningException.REGISTRATION_IN_PROGRESS)
        )
        key.endRegistration()
        key.beginRegistration() // free again once the first one finished
        key.endRegistration()

        key.saveRegistration("csk_1", "auth0|123")
        assertThat(
            assertThrows(ConsentSigningException::class.java) { key.beginRegistration() },
            Matchers.`is`(ConsentSigningException.KEY_ALREADY_REGISTERED)
        )
    }

    // Key generation errors

    @Test
    public fun `generation fails with BIOMETRIC_UNAVAILABLE when the device can't authenticate the user`() {
        val noBiometric = InvalidAlgorithmParameterException(
            IllegalStateException("At least one biometric must be enrolled to create keys requiring user authentication for every use")
        )
        val noScreenLock = InvalidAlgorithmParameterException(
            IllegalStateException("Secure lock screen must be enabled to create keys requiring user authentication")
        )

        listOf(
            noBiometric to ConsentSigningProtection.BIOMETRIC,
            noScreenLock to ConsentSigningProtection.DEVICE_CREDENTIAL
        ).forEach { (error, protection) ->
            val mapped = AndroidConsentKeyStore.generationError(error, protection)
            assertThat(mapped, Matchers.`is`(ConsentSigningException.BIOMETRIC_UNAVAILABLE))
            assertThat(mapped.cause, Matchers.sameInstance<Throwable>(error))
        }
    }

    @Test
    public fun `other generation failures are SIGNING_FAILED`() {
        val noBiometric = InvalidAlgorithmParameterException(IllegalStateException("not enrolled"))
        val otherCause = InvalidAlgorithmParameterException("bad curve")
        val other = NoSuchAlgorithmException("no EC")

        listOf(
            noBiometric to ConsentSigningProtection.NONE,
            otherCause to ConsentSigningProtection.BIOMETRIC,
            other to ConsentSigningProtection.BIOMETRIC
        ).forEach { (error, protection) ->
            val mapped = AndroidConsentKeyStore.generationError(error, protection)
            assertThat(mapped, Matchers.`is`(ConsentSigningException.SIGNING_FAILED))
            assertThat(mapped.cause, Matchers.sameInstance<Throwable>(error))
        }
    }

    @Test
    public fun `generate surfaces BIOMETRIC_UNAVAILABLE from the Keystore`() {
        keyStore.generateError = ConsentSigningException.BIOMETRIC_UNAVAILABLE

        val error = assertThrows(ConsentSigningException::class.java) {
            ConsentSigningKey.generate("bio", ConsentSigningProtection.BIOMETRIC)
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.BIOMETRIC_UNAVAILABLE))
        assertThat(keyStore.keys.isEmpty(), Matchers.`is`(true))
    }

    // Key spec per protection and API level

    @Test
    @Config(sdk = [27])
    public fun `biometric spec on API 27 requires authentication for every use`() {
        val spec = AndroidConsentKeyStore.buildSpec("a", ConsentSigningProtection.BIOMETRIC, false)

        assertThat(spec.isUserAuthenticationRequired, Matchers.`is`(true))
        @Suppress("DEPRECATION")
        assertThat(spec.userAuthenticationValidityDurationSeconds, Matchers.`is`(-1))
        assertThat(spec.isInvalidatedByBiometricEnrollment, Matchers.`is`(true))
        assertThat(spec.purposes, Matchers.`is`(KeyProperties.PURPOSE_SIGN))
        assertThat(spec.digests.toList(), Matchers.`is`(listOf(KeyProperties.DIGEST_SHA256)))
    }

    @Test
    @Config(sdk = [29])
    public fun `device credential spec is unsupported on API 29`() {
        val error = assertThrows(ConsentSigningException::class.java) {
            AndroidConsentKeyStore.buildSpec("a", ConsentSigningProtection.DEVICE_CREDENTIAL, false)
        }
        assertThat(error, Matchers.`is`(ConsentSigningException.PROTECTION_UNSUPPORTED))
    }

    @Test
    @Config(sdk = [30])
    public fun `biometric spec on API 30 allows strong biometrics only, per use`() {
        val spec = AndroidConsentKeyStore.buildSpec("a", ConsentSigningProtection.BIOMETRIC, true)

        assertThat(spec.isUserAuthenticationRequired, Matchers.`is`(true))
        assertThat(spec.userAuthenticationType, Matchers.`is`(KeyProperties.AUTH_BIOMETRIC_STRONG))
        @Suppress("DEPRECATION")
        assertThat(spec.userAuthenticationValidityDurationSeconds, Matchers.`is`(0))
        assertThat(spec.isInvalidatedByBiometricEnrollment, Matchers.`is`(true))
        assertThat(spec.isStrongBoxBacked, Matchers.`is`(true))
    }

    @Test
    @Config(sdk = [33])
    public fun `device credential spec on API 33 allows the device credential, per use`() {
        val spec = AndroidConsentKeyStore.buildSpec("a", ConsentSigningProtection.DEVICE_CREDENTIAL, false)

        assertThat(spec.isUserAuthenticationRequired, Matchers.`is`(true))
        assertThat(spec.userAuthenticationType, Matchers.`is`(KeyProperties.AUTH_DEVICE_CREDENTIAL))
        assertThat(spec.isStrongBoxBacked, Matchers.`is`(false))
    }

    @Test
    @Config(sdk = [33])
    public fun `unprotected spec requires no user authentication but an unlocked device`() {
        val spec = AndroidConsentKeyStore.buildSpec("a", ConsentSigningProtection.NONE, false)

        assertThat(spec.isUserAuthenticationRequired, Matchers.`is`(false))
        assertThat(spec.isUnlockedDeviceRequired, Matchers.`is`(true))
        assertThat(spec.keystoreAlias, Matchers.`is`("a"))
    }

    @Test
    @Config(sdk = [27])
    public fun `unprotected spec builds below API 28, where the unlocked device option does not exist`() {
        val spec = AndroidConsentKeyStore.buildSpec("a", ConsentSigningProtection.NONE, false)

        assertThat(spec.isUserAuthenticationRequired, Matchers.`is`(false))
    }
}
