---
name: auth0-android-passkeys
description: >-
  Use when adding passkey sign-up, sign-in or enrollment to an Android app that
  uses com.auth0.android:auth0.
metadata:
  library: Auth0.Android
  library_version: 4.3.1
---

# Passkeys with Auth0.Android

Follow [examples/passkeys.md](../../examples/passkeys.md) and
[examples/my-account-api.md](../../examples/my-account-api.md) for the code.
These are the places agents go wrong.

## Gotchas

- **The app adds the passkey dependencies itself.** The SDK doesn't depend on
  `androidx.credentials`, and its Gson isn't exposed, so add
  `androidx.credentials:credentials`, `androidx.credentials:credentials-play-services-auth`
  and `com.google.code.gson:gson` to the app module. (`auth0/build.gradle`)
- **`signupWithPasskey` returns a challenge, not credentials.** The credentials
  come from the later `signinWithPasskey` call, which needs `.validateClaims()`.
  (`AuthenticationAPIClient.kt` `signupWithPasskey`)
- **Enrolling a passkey for a signed-in user needs a My Account API token.**
  `MyAccountAPIClient(auth0, accessToken)` accepts any token, but the API needs
  one issued for `https://{domain}/me/`. Get it with
  `credentialsManager.getApiCredentials("https://{domain}/me/", ...)`, which
  needs a refresh token, so login must request `offline_access`.
  ([My Account API](https://auth0.com/docs/manage-users/my-account-api);
  `CredentialsManager.kt` `getApiCredentials`)

## Verify

- `./gradlew assembleDebug` passes with the three dependencies in the app module.
- `signinWithPasskey` calls have `.validateClaims()`.
- `MyAccountAPIClient` gets its token from `getApiCredentials` with the
  `/me/` audience, not from the login credentials.
- Waiting on the developer: on a device with a screen lock, create a passkey,
  sign out, and sign back in with it.
