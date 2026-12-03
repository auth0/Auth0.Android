---
name: auth0-android
description: >-
  Use when adding or changing Auth0 login in a native Android app with the
  com.auth0.android:auth0 SDK, even if the user only says "add login to my
  Android app". Lists where this SDK behaves differently from what you would
  expect; the README and examples/ hold the how-to.
metadata:
  library: Auth0.Android
  library_version: 4.3.1
---

# Auth0.Android

Follow [README.md](../README.md) and [examples/](../examples/) for setup and
code. This file lists only where the SDK surprises agents. Each item cites the
source at the version above.

## Gotchas

- **`withScope()` replaces the default scope.** The default is
  `openid profile email`, with no `offline_access`, so no refresh token is
  stored. Once the access token expires, `getCredentials` fails with
  `CredentialsManagerException.NO_REFRESH_TOKEN`. Pass the full scope, including
  `offline_access`, whenever the app keeps a session.
  (`WebAuthProvider.kt` `withScope`; `CredentialsManagerException.kt`)
- **Only Web Auth validates the ID token.** `AuthenticationAPIClient` requests
  skip validation unless you call `.validateClaims()`, and skipping it only logs
  an error. Call it on every request that returns `Credentials`.
  (`BaseAuthenticationRequest.kt` `validateClaims`)
- **Login and logout each default to the `https` scheme.** If the app uses a
  custom scheme, call `.withScheme()` on the logout builder too, not only on
  login. With `https`, the callback only reaches the app once Android App Links
  are verified for it. (`WebAuthProvider.kt` `withScheme`)
- **`Credentials` has no claims map.** Read the user's claims from
  `credentials.user`; custom claims are in `credentials.user.getExtraInfo()`.
  (`Credentials.kt` `user`; `UserProfile.kt` `getExtraInfo`)
- **README's first snippet hardcodes the client ID and domain.** Put them in
  `strings.xml` and use `Auth0.getInstance(context)`, so they match the
  `auth0Domain` manifest placeholder. (`README.md` "Alternatively")
- **`customTokenExchange(subjectTokenType, subjectToken)` takes the type
  first**, the reverse of `loginWithNativeSocialToken(token, tokenType)`. Both
  are strings, so a swap compiles and fails at runtime.
  (`AuthenticationAPIClient.kt` `customTokenExchange`)
- **Starting any Web Auth flow drops the one in progress.** A logout started
  while a login is pending cancels that login without a callback.
  (`WebAuthProvider.kt` `resetManagerInstance`)

For MFA, read [mfa/SKILL.md](mfa/SKILL.md). For passkeys, read
[passkeys/SKILL.md](passkeys/SKILL.md).

## Verify

- `./gradlew assembleDebug` passes.
- Every `AuthenticationAPIClient` call that returns `Credentials` has
  `.validateClaims()`.
- If the app stores credentials, the login scope includes `offline_access`.
- The callback and logout URLs in the Auth0 application are
  `{scheme}://{domain}/android/{applicationId}/callback`.
- Waiting on the developer: sign in on a device, then call `getCredentials`
  with a `minTtl` longer than the access token's lifetime and confirm it
  returns renewed credentials.
