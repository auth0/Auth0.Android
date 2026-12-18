package com.auth0.android.myaccount.consent

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.annotation.VisibleForTesting
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.InvalidAlgorithmParameterException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * Keystore operations for consent signing keys. Kept behind an interface so tests can use a
 * software key, since Robolectric has no AndroidKeyStore provider.
 */
internal interface ConsentKeyStore {
    fun generate(context: Context, alias: String, protection: ConsentSigningProtection)
    fun contains(alias: String): Boolean
    fun privateKey(alias: String): PrivateKey?
    fun publicKey(alias: String): ECPublicKey?
    fun isHardwareBacked(alias: String): Boolean
    fun delete(alias: String)
}

/**
 * Android Keystore implementation. Same key recipe as [com.auth0.android.dpop.DPoPKeyStore]
 * (P-256, SHA-256, StrongBox first with one retry without it), with a per-label alias and
 * optional user authentication. Failures are thrown; there is no fallback to other storage.
 */
internal class AndroidConsentKeyStore : ConsentKeyStore {

    override fun generate(context: Context, alias: String, protection: ConsentSigningProtection) {
        generate(context, alias, protection, isStrongBoxAvailable(context))
    }

    private fun generate(
        context: Context,
        alias: String,
        protection: ConsentSigningProtection,
        useStrongBox: Boolean
    ) {
        try {
            val generator =
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            generator.initialize(buildSpec(alias, protection, useStrongBox))
            generator.generateKeyPair()
        } catch (e: ProviderException) {
            // Includes StrongBoxUnavailableException. Retry once without StrongBox.
            if (useStrongBox) {
                generate(context, alias, protection, false)
            } else {
                throw ConsentSigningException(ConsentSigningException.Code.SIGNING_FAILED, e)
            }
        } catch (e: GeneralSecurityException) {
            throw generationError(e, protection)
        }
    }

    override fun contains(alias: String): Boolean = withKeyStore { it.containsAlias(alias) }

    override fun privateKey(alias: String): PrivateKey? =
        withKeyStore { it.getKey(alias, null) as? PrivateKey }

    override fun publicKey(alias: String): ECPublicKey? =
        withKeyStore { it.getCertificate(alias)?.publicKey as? ECPublicKey }

    override fun isHardwareBacked(alias: String): Boolean {
        val key = privateKey(alias) ?: throw ConsentSigningException.KEY_NOT_FOUND
        val keyInfo = try {
            KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                .getKeySpec(key, KeyInfo::class.java)
        } catch (e: GeneralSecurityException) {
            throw ConsentSigningException(ConsentSigningException.Code.SIGNING_FAILED, e)
        }
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                    keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                    keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE
        } else {
            @Suppress("DEPRECATION")
            keyInfo.isInsideSecureHardware
        }
    }

    override fun delete(alias: String) {
        withKeyStore { it.deleteEntry(alias) }
    }

    private fun <T> withKeyStore(block: (KeyStore) -> T): T {
        try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            return block(keyStore)
        } catch (e: GeneralSecurityException) {
            throw ConsentSigningException(ConsentSigningException.Code.SIGNING_FAILED, e)
        } catch (e: IOException) {
            throw ConsentSigningException(ConsentSigningException.Code.SIGNING_FAILED, e)
        }
    }

    private fun isStrongBoxAvailable(context: Context): Boolean {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
    }

    internal companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        /**
         * Maps a key generation failure. Android rejects keys that need user authentication with
         * an `InvalidAlgorithmParameterException` caused by an `IllegalStateException` when the
         * device can't authenticate the user (no biometric enrolled, or no secure lock screen):
         * that is [ConsentSigningException.BIOMETRIC_UNAVAILABLE]. Anything else is
         * [ConsentSigningException.SIGNING_FAILED]. The original exception is kept as the cause.
         */
        @VisibleForTesting
        internal fun generationError(
            error: GeneralSecurityException,
            protection: ConsentSigningProtection
        ): ConsentSigningException {
            val cannotAuthenticate = protection != ConsentSigningProtection.NONE &&
                    error is InvalidAlgorithmParameterException &&
                    error.cause is IllegalStateException
            val code = if (cannotAuthenticate) {
                ConsentSigningException.Code.BIOMETRIC_UNAVAILABLE
            } else {
                ConsentSigningException.Code.SIGNING_FAILED
            }
            return ConsentSigningException(code, error)
        }

        /**
         * Builds the key spec for [protection]. Throws
         * [ConsentSigningException.PROTECTION_UNSUPPORTED] for
         * [ConsentSigningProtection.DEVICE_CREDENTIAL] below API 30.
         */
        @VisibleForTesting
        internal fun buildSpec(
            alias: String,
            protection: ConsentSigningProtection,
            useStrongBox: Boolean
        ): KeyGenParameterSpec {
            val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
            if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            when (protection) {
                ConsentSigningProtection.BIOMETRIC -> {
                    builder.setUserAuthenticationRequired(true)
                    builder.setInvalidatedByBiometricEnrollment(true)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        builder.setUserAuthenticationParameters(
                            0,
                            KeyProperties.AUTH_BIOMETRIC_STRONG
                        )
                    } else {
                        // -1: authentication is required for every use, and only biometrics work.
                        @Suppress("DEPRECATION")
                        builder.setUserAuthenticationValidityDurationSeconds(-1)
                    }
                }

                ConsentSigningProtection.DEVICE_CREDENTIAL -> {
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
                        throw ConsentSigningException.PROTECTION_UNSUPPORTED
                    }
                    builder.setUserAuthenticationRequired(true)
                    builder.setUserAuthenticationParameters(
                        0,
                        KeyProperties.AUTH_DEVICE_CREDENTIAL
                    )
                }

                ConsentSigningProtection.NONE -> {
                    // No user presence, so at least keep the key unusable while the device is locked.
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        builder.setUnlockedDeviceRequired(true)
                    }
                }
            }
            return builder.build()
        }
    }
}
