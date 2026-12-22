---
name: passkeys
description: Use when adding passkey sign-up/sign-in or passkey enrollment to an Android app built with Auth0.Android — signup, login, and adding a passkey to a signed-in account with Credential Manager.
metadata:
  library_version: 4.3.2
---

# Auth0.Android — Passkeys

**Minimum version:** 3.8.0 (signup/login public on `AuthenticationAPIClient` since 3.2.0; My Account enrollment since 3.8.0). Passkeys run only on Android 9 (API 28) or later, although the SDK's own minSdk is lower (21 in 3.x, 26 in 4.x).

Native apps use the SDK's passkey API: Auth0 challenge, then an AndroidX Credential Manager ceremony, then `signinWithPasskey` (or `MyAccountAPIClient.enroll`) with the credential. The app declares the Credential Manager and Gson dependencies itself.

## Flows

```groovy
// app/build.gradle: not provided by the Auth0 SDK
implementation "androidx.credentials:credentials:<version>"
implementation "androidx.credentials:credentials-play-services-auth:<version>"
implementation "com.google.code.gson:gson:<version>"   // the app calls Gson() directly
```

```kotlin
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import com.auth0.android.authentication.AuthenticationAPIClient
import com.auth0.android.myaccount.MyAccountAPIClient
import com.auth0.android.request.PublicKeyCredentials
import com.google.gson.Gson

// Inside a coroutine; `account`, `context`, `credentialManager` and `credentialsManager` already exist.
val authentication = AuthenticationAPIClient(account)

// Login (signup: authentication.signupWithPasskey(userData, "{realm}").await() + CreatePublicKeyCredentialRequest/createCredential)
val challenge = authentication.passkeyChallenge("{realm}").await()
val result = credentialManager.getCredential(
    context, GetCredentialRequest(listOf(GetPublicKeyCredentialOption(Gson().toJson(challenge.authParamsPublicKey)))))
// The String overload takes the raw Credential Manager JSON; no Gson parsing needed
val credentials = authentication.signinWithPasskey(
    challenge.authSession, (result.credential as PublicKeyCredential).authenticationResponseJson, "{realm}")
    .setScope("openid profile email offline_access")
    .validateClaims()
    .await()
credentialsManager.saveCredentials(credentials)

// Enrollment (signed-in user)
val apiCreds = credentialsManager.awaitApiCredentials(
    audience = "https://YOUR_CUSTOM_DOMAIN/me/", scope = "create:me:authentication_methods")
val myAccount = MyAccountAPIClient(account, apiCreds.accessToken)
val enrollment = myAccount.passkeyEnrollmentChallenge().await()
val created = credentialManager.createCredential(
    context, CreatePublicKeyCredentialRequest(Gson().toJson(enrollment.authParamsPublicKey))) as CreatePublicKeyCredentialResponse
val method = myAccount.enroll(
    Gson().fromJson(created.registrationResponseJson, PublicKeyCredentials::class.java), enrollment).await()
```

## Gotchas

- Chain `.validateClaims()` on every `signinWithPasskey`. Without it the SDK skips ID-token validation and only logs an error.
- There is no signup-completion call. After `signupWithPasskey` and `createCredential`, finish with `signinWithPasskey(signupChallenge.authSession, created.registrationResponseJson, "{realm}")` (the raw JSON `String` overload), not the login challenge.
- Never `saveCredentials` the `/me/` token; it replaces the user's login credentials. `awaitApiCredentials` stores it per audience.
- `signinWithPasskey` sends no `scope` unless you call `.setScope(...)` (its KDoc claims a default, but the code does not apply one). Always set it, e.g. `"openid profile email offline_access"`. Without `offline_access` there is no refresh token, and `awaitApiCredentials` fails with `NO_REFRESH_TOKEN`.
- `awaitApiCredentials` exchanges the login refresh token for the `/me/` audience. That only works if the application's Multi-Resource Refresh Token (MRRT) policy includes `https://YOUR_CUSTOM_DOMAIN/me/` with `create:me:authentication_methods`, and the application has a My Account API client grant.
- Configure the SDK with the tenant's custom domain (`com_auth0_domain` / `Auth0.getInstance`). Auth0 rejects `/passkey/challenge` and `/passkey/register` calls made to the default `{tenant}.auth0.com` domain.
- Set the app's package name and SHA-256 fingerprint in the application's Device Settings; Auth0 hosts `assetlinks.json`.
- With identifier verification on the connection (4.2.0+), the signup challenge has `verificationRequired`. Collect the OTP codes before calling `createCredential`, then pass `verification = mapOf(PasskeyVerificationMethod.EMAIL to code)` and `verificationRequired = challenge.verificationRequired.orEmpty()` to `signinWithPasskey`. If it fails with `isPasskeyVerificationRetryable == true` (wrong code), re-collect the codes for `error.passkeyVerificationRequired` and call `signinWithPasskey` again with the same credential and `error.passkeyAuthSession`; don't create a new passkey. Any other error means restart from `signupWithPasskey`.

Remaining tenant passkey setup (passkey grant, connection settings) and the shared protocol are SDK-independent and not covered here.
