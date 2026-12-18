package com.auth0.android.myaccount.consent

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.annotation.VisibleForTesting
import java.security.GeneralSecurityException
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.util.concurrent.ConcurrentHashMap

/**
 * A device-bound ES256 key, kept in the Android Keystore, that signs consent approvals.
 *
 * Generate a key once per protection factor, register it with
 * `MyAccountAPIClient.registerConsentSigningKey(...)`, and pass it to
 * `MyAccountAPIClient.approveConsent(...)` to approve rich consents (consents with
 * `authorization_details`) with a signature. The private key never leaves the Keystore.
 *
 * Requires `Auth0.getInstance(context, ...)` at app start: the SDK uses the stored application
 * context for the Keystore and the key metadata. Without it, [generate], [load] and [delete]
 * throw [ConsentSigningException.SDK_NOT_INITIALIZED].
 *
 * Local keys and their metadata survive logout. Delete them with [delete] (this device only) or
 * `MyAccountAPIClient.deleteConsentSigningKey(kid)` (Auth0 and this device).
 */
public class ConsentSigningKey internal constructor(
    /** The app-chosen label that identifies this key on the device. */
    public val label: String,
    /** How the user must authenticate before each signature. */
    public val protection: ConsentSigningProtection,
    /** Whether the key lives in secure hardware (TEE or StrongBox). Auth0 doesn't attest keys. */
    public val isHardwareBacked: Boolean,
    private val registry: ConsentKeyRegistry,
    private val keyStore: ConsentKeyStore,
    /** The public key this handle was created for, to detect a key replaced under [label]. */
    private val publicKeyEncoded: ByteArray
) {

    /** The identifier Auth0 assigned when the key was registered, or `null` until then. */
    public val kid: String?
        get() = registry.kid(label)

    /** Whether this key was registered for a user other than [subject]. `false` if unknown. */
    internal fun registeredForAnotherUser(subject: String): Boolean =
        registry.registeredForAnotherUser(label, subject)

    internal val requiresUserAuthentication: Boolean
        get() = protection != ConsentSigningProtection.NONE

    /** Saves the register response, unless the key under [label] was replaced meanwhile. */
    internal fun saveRegistration(kid: String, subject: String?) {
        synchronized(lockFor(label)) {
            checkCurrent()
            registry.saveRegistration(label, kid, subject)
        }
    }

    /**
     * Marks this key as being registered, so a second concurrent registration fails fast instead
     * of creating a second key on the server. Pair it with [endRegistration].
     */
    internal fun beginRegistration() {
        synchronized(lockFor(label)) {
            if (kid != null) {
                throw ConsentSigningException.KEY_ALREADY_REGISTERED
            }
            if (!registering.add(label)) {
                throw ConsentSigningException.REGISTRATION_IN_PROGRESS
            }
        }
    }

    internal fun endRegistration() {
        registering.remove(label)
    }

    /** The public key as the JWK the register endpoint expects. */
    internal fun publicJwk(): Map<String, String> = ConsentJws.jwk(checkCurrent())

    /** A `SHA256withECDSA` [Signature] initialised for signing with this key. */
    internal fun initSignature(): Signature {
        checkCurrent()
        val privateKey = keyStore.privateKey(aliasFor(label))
            ?: throw ConsentSigningException.KEY_NOT_FOUND
        return try {
            Signature.getInstance(SIGNATURE_ALGORITHM).apply { initSign(privateKey) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw ConsentSigningException(ConsentSigningException.Code.KEY_INVALIDATED, e)
        } catch (e: GeneralSecurityException) {
            throw ConsentSigningException(ConsentSigningException.Code.SIGNING_FAILED, e)
        }
    }

    /**
     * The current public key under [label]. Throws [ConsentSigningException.KEY_NOT_FOUND] if the
     * key was deleted, or replaced by another key since this handle was created: [load] it again.
     */
    private fun checkCurrent(): ECPublicKey {
        val current = keyStore.publicKey(aliasFor(label))
        if (current == null || !current.encoded.contentEquals(publicKeyEncoded)) {
            throw ConsentSigningException.KEY_NOT_FOUND
        }
        return current
    }

    public companion object {
        /**
         * One lock per label: generate, load, delete and registration updates for a label can't
         * interleave, and slow work on one label doesn't block the others.
         */
        private val locks = ConcurrentHashMap<String, Any>()

        /** Labels with a registration request in flight. */
        private val registering: MutableSet<String> = ConcurrentHashMap.newKeySet()

        private fun lockFor(label: String): Any = locks.computeIfAbsent(label) { Any() }
        private const val ALIAS_PREFIX = "auth0.consent."
        private const val SIGNATURE_ALGORITHM = "SHA256withECDSA"

        @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
        internal var defaultKeyStore: ConsentKeyStore = AndroidConsentKeyStore()

        internal fun aliasFor(label: String): String = ALIAS_PREFIX + label

        /**
         * Generates a new consent signing key in the Android Keystore. StrongBox is used when the
         * device has it, otherwise the TEE.
         *
         * This is a local, synchronous operation: no network and no UI. It does slow Keystore work
         * (generating a StrongBox key can take a second or more), so call it off the main thread,
         * e.g. with `withContext(Dispatchers.IO)`.
         *
         * ## Recovery
         *
         * - [ConsentSigningException.KEY_ALREADY_EXISTS]: use [load], or [delete] the label first
         *   to replace the key. A registered key is never replaced silently. If [load] returns
         *   `null` for this label, the key lost its metadata: [delete] it and generate again.
         * - [ConsentSigningException.KEY_INVALIDATED] later, when signing (e.g. a new fingerprint
         *   was enrolled): call `MyAccountAPIClient.deleteConsentSigningKey(kid)` with the key's
         *   [kid] (if it has one), then generate and register a new key.
         * - [ConsentSigningException.BIOMETRIC_UNAVAILABLE]: the device can't authenticate the user
         *   for this protection (no biometric enrolled, or no screen lock). Ask the user to set one
         *   up, or choose another protection.
         * - [ConsentSigningException.HARDWARE_UNAVAILABLE] or
         *   [ConsentSigningException.PROTECTION_UNSUPPORTED]: choose another protection, or tell
         *   the user the device isn't supported.
         *
         * @param label an app-chosen label for the key, e.g. `"biometric"`.
         * @param protection how the user must authenticate before each signature.
         * [ConsentSigningProtection.DEVICE_CREDENTIAL] requires API 30+.
         * @param allowSoftwareKey keep the key even if it isn't hardware-backed. Only honoured
         * when the host app is debuggable (e.g. emulators); ignored in release builds.
         * @return the new key. Register it before using it to sign.
         * @throws ConsentSigningException [ConsentSigningException.KEY_ALREADY_EXISTS] if the
         * label is in use (call [delete] first), [ConsentSigningException.PROTECTION_UNSUPPORTED],
         * [ConsentSigningException.BIOMETRIC_UNAVAILABLE],
         * [ConsentSigningException.HARDWARE_UNAVAILABLE], [ConsentSigningException.SDK_NOT_INITIALIZED]
         * or [ConsentSigningException.SIGNING_FAILED].
         */
        @JvmStatic
        @JvmOverloads
        @Throws(ConsentSigningException::class)
        public fun generate(
            label: String,
            protection: ConsentSigningProtection,
            allowSoftwareKey: Boolean = false
        ): ConsentSigningKey = synchronized(lockFor(label)) {
            val context = ConsentKeyRegistry.storedContext()
            val keyStore = defaultKeyStore
            val alias = aliasFor(label)
            if (keyStore.contains(alias)) {
                throw ConsentSigningException.KEY_ALREADY_EXISTS
            }
            if (protection == ConsentSigningProtection.DEVICE_CREDENTIAL &&
                Build.VERSION.SDK_INT < Build.VERSION_CODES.R
            ) {
                throw ConsentSigningException.PROTECTION_UNSUPPORTED
            }
            keyStore.generate(context, alias, protection)

            val isHardwareBacked = try {
                keyStore.isHardwareBacked(alias)
            } catch (e: ConsentSigningException) {
                keyStore.delete(alias)
                throw e
            }
            if (!isHardwareBacked && !(allowSoftwareKey && isDebuggable(context))) {
                keyStore.delete(alias)
                throw ConsentSigningException.HARDWARE_UNAVAILABLE
            }

            val publicKey = keyStore.publicKey(alias)
            if (publicKey == null) {
                // Don't leave a key behind that load can't use and generate can't replace.
                keyStore.delete(alias)
                throw ConsentSigningException(
                    ConsentSigningException.Code.SIGNING_FAILED,
                    IllegalStateException("The generated key has no readable public key")
                )
            }
            val registry = ConsentKeyRegistry.from()
            registry.clear(label)
            registry.saveProtection(label, protection)
            ConsentSigningKey(label, protection, isHardwareBacked, registry, keyStore, publicKey.encoded)
        }

        /**
         * Loads a key generated earlier with [generate]. This reads the Keystore: call it off the
         * main thread.
         *
         * If the Keystore still holds a key for [label] but its metadata is gone (for example after
         * the app's preferences were cleared or restored from a backup), this returns `null` while
         * [generate] fails with [ConsentSigningException.KEY_ALREADY_EXISTS]. Call [delete] for the
         * label, then [generate] and register a new key.
         *
         * @param label the label used when the key was generated.
         * @return the key, or `null` if there is no usable key for this label.
         * @throws ConsentSigningException [ConsentSigningException.SDK_NOT_INITIALIZED], or
         * [ConsentSigningException.SIGNING_FAILED] if the Keystore can't be read.
         */
        @JvmStatic
        @Throws(ConsentSigningException::class)
        public fun load(label: String): ConsentSigningKey? = synchronized(lockFor(label)) {
            val registry = ConsentKeyRegistry.from()
            val keyStore = defaultKeyStore
            val alias = aliasFor(label)
            if (!keyStore.contains(alias)) {
                return null
            }
            val protection = registry.protection(label) ?: return null
            val publicKey = keyStore.publicKey(alias) ?: return null
            ConsentSigningKey(
                label,
                protection,
                keyStore.isHardwareBacked(alias),
                registry,
                keyStore,
                publicKey.encoded
            )
        }

        /**
         * Deletes the key and its metadata from this device only. The key stays registered with
         * Auth0; use `MyAccountAPIClient.deleteConsentSigningKey(kid)` to remove both. This
         * writes to the Keystore: call it off the main thread.
         *
         * @param label the label used when the key was generated.
         * @throws ConsentSigningException [ConsentSigningException.SDK_NOT_INITIALIZED], or
         * [ConsentSigningException.SIGNING_FAILED] if the Keystore entry can't be deleted.
         */
        @JvmStatic
        @Throws(ConsentSigningException::class)
        public fun delete(label: String) {
            synchronized(lockFor(label)) {
                val registry = ConsentKeyRegistry.from()
                defaultKeyStore.delete(aliasFor(label))
                registry.clear(label)
            }
        }

        /**
         * Deletes the local key registered under [kid], if this device holds it. Keys of other
         * devices have no local entry, so nothing changes for them.
         */
        @Throws(ConsentSigningException::class)
        internal fun deleteLocalKey(kid: String) {
            val label = ConsentKeyRegistry.from().labelForKid(kid) ?: return
            synchronized(lockFor(label)) {
                val registry = ConsentKeyRegistry.from()
                if (registry.labelForKid(kid) != label || registry.kid(label) != kid) {
                    return
                }
                defaultKeyStore.delete(aliasFor(label))
                registry.clear(label)
            }
        }

        private fun isDebuggable(context: Context): Boolean =
            (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
    }
}
