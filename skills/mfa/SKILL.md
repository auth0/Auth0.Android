---
name: mfa
description: Use when adding MFA to an Android app built with Auth0.Android — detecting mfa_required, enrolling, challenging, and verifying factors through the MFA client.
metadata:
  library_version: 4.3.2
---

# Auth0.Android — MFA

**Minimum version:** 3.13.0 (`mfaClient()` landed in 3.13.0; the old `AuthenticationAPIClient` MFA methods were deprecated in 3.14.0 and removed in 4.0.0). Early Access: enable the MFA grant type in Dashboard → Applications → Advanced Settings → Grant Types.

API-driven MFA (Flexible Factors Grant). Snippets are Kotlin.

## Flow

`login()` fails with `AuthenticationException`; `setAudience` and `setScope` are builder methods on the returned request:

```kotlin
import com.auth0.android.authentication.AuthenticationException
import com.auth0.android.authentication.mfa.MfaEnrollmentType
import com.auth0.android.authentication.mfa.MfaException.MfaEnrollmentException // all four Mfa*Exception classes are nested in MfaException
import com.auth0.android.authentication.mfa.MfaVerificationType
import com.auth0.android.callback.Callback
import com.auth0.android.result.Credentials
import com.auth0.android.result.EnrollmentChallenge // also OobEnrollmentChallenge, TotpEnrollmentChallenge

authentication.login("user@example.com", "password", "Username-Password-Authentication")
    .setAudience("https://api.example.com")
    .setScope("openid profile email")
    .validateClaims()
    .start(object : Callback<Credentials, AuthenticationException> {
        override fun onFailure(exception: AuthenticationException) {
            if (exception.isMultifactorRequired) {
                val mfaToken = exception.mfaRequiredErrorPayload?.mfaToken
                val requirements = exception.mfaRequiredErrorPayload?.mfaRequirements
                // requirements?.enroll -> no factors yet; requirements?.challenge -> enrolled
            }
        }
        override fun onSuccess(credentials: Credentials) { }
    })
```

`authentication.mfaClient(mfaToken)` returns the MFA client; calls take a `Callback` or `.await()`.

```kotlin
// In a suspend fun. `userEnteredCode` is the OTP, recovery code or SMS/email binding code.
val mfaClient = authentication.mfaClient(mfaToken)
val authenticator = mfaClient
    .getAuthenticators(factorsAllowed = requirements?.challenge.orEmpty().map { it.type })
    .await().firstOrNull() ?: return // none match: enroll instead (or let the user pick from the list)
val credentials = when (authenticator.authenticatorType) {
    "otp" -> mfaClient.verify(MfaVerificationType.Otp(otp = userEnteredCode)).await() // no challenge
    "recovery-code" -> mfaClient.verify(MfaVerificationType.RecoveryCode(code = userEnteredCode)).await() // no challenge
    else -> { // "oob": SMS, voice, email, push
        val challenge = mfaClient.challenge(authenticatorId = authenticator.id).await()
        mfaClient.verify(MfaVerificationType.Oob(oobCode = challenge.oobCode!!, bindingCode = userEnteredCode)).await()
    }
}
credentialsManager.saveCredentials(credentials) // verify() returns plain Credentials
```

- `getAuthenticators(factorsAllowed)` → `List<Authenticator>`. `factorsAllowed` is matched against `Authenticator.type` (`phone`, `email`, `otp`, `push-notification`, `recovery-code`), but the sample branches on `authenticatorType` (`oob`, `otp`, `recovery-code`): two different fields. `requirements.challenge` can include `recovery-code`. If `challenge` is empty, enroll instead.
- `enroll(MfaEnrollmentType.Phone("+1…") | .Email("…") | .Otp | .Push)` → sealed `EnrollmentChallenge`; `when`-branch to `TotpEnrollmentChallenge` (`secret`, `barcodeUri`, `recoveryCodes`) or `OobEnrollmentChallenge` (`oobCode`, `bindingMethod`). `.Push` deserializes as `TotpEnrollmentChallenge` (it has `barcodeUri`) and its `oobCode` is null even though the server sends one, so the `OobEnrollmentChallenge` branch applies to `.Phone` and `.Email` only.
- `verify(MfaVerificationType.Otp | .Oob(oobCode, bindingCode) | .RecoveryCode(code))` → `Credentials`. It is a plain `Request`, so there is no `validateClaims()`. `bindingCode` is optional: omit it when the challenge has no `bindingMethod` (push). Auth0 then answers `authorization_pending` until the user approves, so retry.

## Gotchas

- `challenge()` always requests an out-of-band challenge (it sends `challenge_type: oob`), so challenge only an enrolled SMS, voice, email or push factor before `verify`; the challenge delivers the code. Verify an enrolled `otp` factor directly with `MfaVerificationType.Otp` (Auth0 lets OTP skip the challenge). A just-enrolled factor verifies with its enrollment response.
- Type the enroll callback as `Callback<EnrollmentChallenge, MfaEnrollmentException>` and `when`-branch inside; `Callback<TotpEnrollmentChallenge, …>` does not compile.
- `mfa_required` can also come from a refresh, not only from `login()`: `getCredentials` / `getApiCredentials` (and the `await…` variants) fail with `CredentialsManagerException`; check `error == CredentialsManagerException.MFA_REQUIRED`, then take `error.mfaToken` (or `error.mfaRequiredErrorPayload`) and continue with `authentication.mfaClient(mfaToken)`.
- Errors (`MfaListAuthenticatorsException`, `MfaEnrollmentException`, `MfaChallengeException`, `MfaVerifyException`): branch on `error.getCode()`, not `getDescription()`. `getCode()` is a function in Kotlin, so `error.code` does not compile. Codes: `invalid_token` (MFA token expired, restart login), `invalid_grant` / `invalid_oob_code` / `invalid_binding_code` (wrong or expired code), `enrollment_conflict`, `unsupported_challenge_type`.

Tenant MFA setup, the step-up protocol values (`acr_values`, `max_age=0`), `amr` claim values, and MFA error codes are SDK-independent and not covered here.
