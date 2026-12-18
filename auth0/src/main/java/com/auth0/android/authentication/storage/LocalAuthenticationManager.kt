package com.auth0.android.authentication.storage

import androidx.annotation.VisibleForTesting
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.auth0.android.callback.Callback


internal class LocalAuthenticationManager(
    private val activity: FragmentActivity,
    private val authenticationOptions: LocalAuthenticationOptions,
    private val biometricManager: BiometricManager = BiometricManager.from(activity),
    @get:VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal val resultCallback: Callback<Boolean, CredentialsManagerException>,
) : BiometricResultCallback() {

    private val authenticator = BiometricAuthenticator(activity, biometricManager)

    fun authenticate() {
        val authenticationLevels = if (authenticationOptions.enableDeviceCredentialFallback) {
            authenticationOptions.authenticationLevel.value or AuthenticationLevel.DEVICE_CREDENTIAL.value
        } else {
            authenticationOptions.authenticationLevel.value
        }

        val availability = authenticator.checkAvailability(authenticationLevels)
        if (availability is BiometricAvailability.Unavailable) {
            resultCallback.onFailure(generateExceptionFromUnavailability(availability))
            return
        }

        val biometricPromptInfo = authenticationOptions.run {
            BiometricAuthenticator.promptInfo(
                title,
                subtitle,
                description,
                negativeButtonText,
                authenticationLevels
            )
        }
        if (!authenticator.authenticate(biometricPromptInfo, null, this)) {
            // A consent prompt is open on this activity; a second prompt would take its result.
            resultCallback.onFailure(CredentialsManagerException.BIOMETRIC_PROMPT_IN_PROGRESS)
        }
    }

    override fun onResult(result: BiometricResult) {
        when (result) {
            is BiometricResult.Success -> resultCallback.onSuccess(true)
            is BiometricResult.Error ->
                resultCallback.onFailure(generateExceptionFromAuthenticationError(result.errorCode))
        }
    }

    private fun generateExceptionFromUnavailability(
        availability: BiometricAvailability.Unavailable
    ): CredentialsManagerException = when (availability.reason) {
        BiometricAvailability.Reason.DEVICE_CREDENTIAL_NEEDS_API_30 ->
            CredentialsManagerException.BIOMETRIC_ERROR_DEVICE_CREDENTIAL_NOT_AVAILABLE

        BiometricAvailability.Reason.STRONG_WITH_FALLBACK_UNSUPPORTED ->
            CredentialsManagerException.BIOMETRIC_ERROR_STRONG_AND_DEVICE_CREDENTIAL_NOT_AVAILABLE

        BiometricAvailability.Reason.NOT_AVAILABLE ->
            generateExceptionFromAuthenticationPossibilityError(availability.biometricManagerCode)
    }

    private fun generateExceptionFromAuthenticationPossibilityError(errorCode: Int?): CredentialsManagerException {
        val exceptionCode = mapOf(
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE to CredentialsManagerException.BIOMETRIC_ERROR_HW_UNAVAILABLE,
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED to CredentialsManagerException.BIOMETRIC_ERROR_NONE_ENROLLED,
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE to CredentialsManagerException.BIOMETRIC_ERROR_NO_HARDWARE,
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED to CredentialsManagerException.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED,
            BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED to CredentialsManagerException.BIOMETRIC_ERROR_UNSUPPORTED,
            BiometricManager.BIOMETRIC_STATUS_UNKNOWN to CredentialsManagerException.BIOMETRIC_ERROR_STATUS_UNKNOWN
        )
        return exceptionCode[errorCode]
            ?: CredentialsManagerException.BIOMETRIC_AUTHENTICATION_CHECK_FAILED
    }

    private fun generateExceptionFromAuthenticationError(errorCode: Int): CredentialsManagerException {
        val exceptionCode = mapOf(
            BiometricPrompt.ERROR_HW_UNAVAILABLE to CredentialsManagerException.BIOMETRIC_ERROR_HW_UNAVAILABLE,
            BiometricPrompt.ERROR_UNABLE_TO_PROCESS to CredentialsManagerException.BIOMETRIC_ERROR_UNABLE_TO_PROCESS,
            BiometricPrompt.ERROR_TIMEOUT to CredentialsManagerException.BIOMETRIC_ERROR_TIMEOUT,
            BiometricPrompt.ERROR_NO_SPACE to CredentialsManagerException.BIOMETRIC_ERROR_NO_SPACE,
            BiometricPrompt.ERROR_CANCELED to CredentialsManagerException.BIOMETRIC_ERROR_CANCELED,
            BiometricPrompt.ERROR_LOCKOUT to CredentialsManagerException.BIOMETRIC_ERROR_LOCKOUT,
            BiometricPrompt.ERROR_VENDOR to CredentialsManagerException.BIOMETRIC_ERROR_VENDOR,
            BiometricPrompt.ERROR_LOCKOUT_PERMANENT to CredentialsManagerException.BIOMETRIC_ERROR_LOCKOUT_PERMANENT,
            BiometricPrompt.ERROR_USER_CANCELED to CredentialsManagerException.BIOMETRIC_ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_NO_BIOMETRICS to CredentialsManagerException.BIOMETRIC_ERROR_NO_BIOMETRICS,
            BiometricPrompt.ERROR_HW_NOT_PRESENT to CredentialsManagerException.BIOMETRIC_ERROR_HW_NOT_PRESENT,
            BiometricPrompt.ERROR_NEGATIVE_BUTTON to CredentialsManagerException.BIOMETRIC_ERROR_NEGATIVE_BUTTON,
            BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL to CredentialsManagerException.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL,
        )
        return exceptionCode[errorCode]
            ?: CredentialsManagerException.BIOMETRIC_AUTHENTICATION_FAILED
    }
}
