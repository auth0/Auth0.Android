---
name: auth0-android-mfa
description: >-
  Use when adding multi-factor authentication to an Android app that uses
  com.auth0.android:auth0, including handling mfa_required with the MFA API.
metadata:
  library: Auth0.Android
  library_version: 4.3.1
---

# MFA with Auth0.Android

Follow
[examples/authentication-api/mfa-flexible-factors.md](../../examples/authentication-api/mfa-flexible-factors.md)
for the code. These are the places agents go wrong.

## Gotchas

- **Use `authentication.mfaClient(mfaToken)`.** Version 4 removed
  `loginWithOTP`, `loginWithOOB`, `loginWithRecoveryCode` and
  `multifactorChallenge`; don't call them or hand-build `/oauth/token` MFA
  requests. ([V4_MIGRATION_GUIDE.md](../../V4_MIGRATION_GUIDE.md))
- **`mfaClient(...).verify()` doesn't validate the ID token**, and it has no
  `validateClaims()`. Don't trust its ID token claims for access decisions.
  (`MfaApiClient.kt` `verify`)
- **The SDK doesn't wait for push approval.** It has no polling, so call
  `verify` again on an interval while `error.getCode()` is
  `authorization_pending`, and stop on success or any other error.
  ([Auth0 docs](https://auth0.com/docs/secure/multi-factor-authentication/authenticate-using-ropg-flow-with-mfa/enroll-and-challenge-push-authenticators))

## Verify

- `./gradlew assembleDebug` passes.
- No removed MFA method or hand-written `/oauth/token` request remains.
- Waiting on the developer: sign in with a user enrolled in the factor, complete
  the challenge, and confirm the app receives credentials.
