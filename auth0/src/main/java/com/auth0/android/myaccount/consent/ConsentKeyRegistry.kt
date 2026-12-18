package com.auth0.android.myaccount.consent

import android.content.Context
import com.auth0.android.Auth0
import com.auth0.android.authentication.storage.SharedPreferencesStorage
import com.auth0.android.authentication.storage.Storage
import com.auth0.android.dpop.DPoPUtil
import java.security.MessageDigest

/**
 * Non-secret metadata for each consent signing key label: its protection, and once registered,
 * the `kid` and a SHA-256 hash of the `sub` of the user it was registered for (only compared,
 * so the user ID itself isn't stored). The private key itself stays in the Keystore. Logout
 * doesn't clear these entries.
 */
internal class ConsentKeyRegistry(private val storage: Storage) {

    fun protection(label: String): ConsentSigningProtection? {
        val name = storage.retrieveString(protectionKey(label)) ?: return null
        return ConsentSigningProtection.values().firstOrNull { it.name == name }
    }

    fun kid(label: String): String? = storage.retrieveString(kidKey(label))

    /** Whether [label] was registered for a user other than [subject]. `false` if unknown. */
    fun registeredForAnotherUser(label: String, subject: String): Boolean {
        val stored = storage.retrieveString(subjectKey(label)) ?: return false
        return stored != hashSubject(subject)
    }

    fun labelForKid(kid: String): String? = storage.retrieveString(kidLookupKey(kid))

    fun saveProtection(label: String, protection: ConsentSigningProtection) {
        storage.store(protectionKey(label), protection.name)
    }

    fun saveRegistration(label: String, kid: String, subject: String?) {
        // The kid is written last, so the lookup and subject exist whenever the kid is visible.
        storage.store(subjectKey(label), subject?.let(::hashSubject))
        storage.store(kidLookupKey(kid), label)
        storage.store(kidKey(label), kid)
    }

    fun clear(label: String) {
        kid(label)?.let { storage.remove(kidLookupKey(it)) }
        storage.remove(kidKey(label))
        storage.remove(subjectKey(label))
        storage.remove(protectionKey(label))
    }

    internal companion object {
        internal const val PREFERENCES_NAME = "com.auth0.consent_signing_keys"

        /** The registry in the app's private preferences, using the context stored by `Auth0.getInstance(context, ...)`. */
        @Throws(ConsentSigningException::class)
        fun from(): ConsentKeyRegistry =
            ConsentKeyRegistry(SharedPreferencesStorage(storedContext(), PREFERENCES_NAME))

        /** The application context stored by `Auth0.getInstance(context, ...)`, or [ConsentSigningException.SDK_NOT_INITIALIZED]. */
        @Throws(ConsentSigningException::class)
        fun storedContext(): Context =
            Auth0.applicationContext ?: throw ConsentSigningException.SDK_NOT_INITIALIZED

        private fun hashSubject(subject: String): String = DPoPUtil.encodeBase64Url(
            MessageDigest.getInstance("SHA-256").digest(subject.toByteArray(Charsets.UTF_8))
        )

        private fun protectionKey(label: String) = "label.$label.protection"
        private fun kidKey(label: String) = "label.$label.kid"
        private fun subjectKey(label: String) = "label.$label.sub"
        private fun kidLookupKey(kid: String) = "kid.$kid"
    }
}
