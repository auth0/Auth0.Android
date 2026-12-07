# Signup with Email or Phone OTP

Create a passwordless account in the same `/e/authorize` flow used for sign-in. The sequence is
`authorize` → `signup` → `identify` → `challengeEmail` (or `challengePhone`) → `verifyOtp` →
`confirmSignup` (see [authorize.md](authorize.md) for the next-action pattern).

Each step before `confirmSignup` completes by throwing an `EmbeddedAuthException` whose `error` is
`EmbeddedAuthError.InsufficientAuthorization`; its `nextActions` tell you what to call next.
`confirmSignup` creates the account and returns `Credentials`.

`SIGNUP` and `CONFIRM_SIGNUP` are in the default capabilities. To keep signup out of your app, pass
a `capabilities` set to `authorize` that leaves them out.

The account can be secured with a password, see [Signup with a password](#signup-with-a-password), or with a passkey,
see [Signup with a passkey](signup-passkey.md). It is one or the other, never both.

```kotlin
val embedded = EmbeddedAuthClient(Auth0.getInstance("YOUR_CLIENT_ID", "YOUR_DOMAIN"))

// 1. Start the flow. When the connection allows sign-ups, the next actions include NextAction.Signup.
//    signup.passwordRequirement and signup.passkeyRequirement say whether the connection collects a password
//    or offers a passkey (NONE, OPTIONAL or REQUIRED).
try {
    embedded.authorize("Username-Password-Authentication").await()
} catch (e: EmbeddedAuthException) {
    val nextActions = (e.error as? EmbeddedAuthError.InsufficientAuthorization)?.nextActions ?: throw e
    val signup = nextActions.filterIsInstance<NextAction.Signup>().firstOrNull()
    // signup == null: show sign-in only.
    // signup.identifiers: each SignupIdentifier has the `type` to pass to identify() and whether it is `required`.
}

// 2. Start signup. Continues with the identify step.
try {
    embedded.signup().await()
} catch (e: EmbeddedAuthException) {
    when (e.error) {
        is EmbeddedAuthError.InsufficientAuthorization -> { /* continuation → identify */ }
        EmbeddedAuthError.NoNextSteps -> { /* signup isn't available */ }
        else -> { /* other terminal error */ }
    }
}

// 3. Identify the new user. Continues with a ChallengeEmail action.
try {
    embedded.identify("user@example.com", IdentifierType.EMAIL).await()
} catch (e: EmbeddedAuthException) {
    when (e.error) {
        is EmbeddedAuthError.InsufficientAuthorization -> { /* continuation → challengeEmail */ }
        else -> { /* other terminal error */ }
    }
}

// 4. Send the code, using the index from NextAction.ChallengeEmail. Continues with VerifyOtp.
try {
    embedded.challengeEmail(index = 0).await()
} catch (e: EmbeddedAuthException) { /* continuation → verifyOtp */ }

// 5. Verify the code. Continues with NextAction.ConfirmSignup once the identifier is verified.
try {
    embedded.verifyOtp("123456").await()
} catch (e: EmbeddedAuthException) {
    when (val error = e.error) {
        is EmbeddedAuthError.InsufficientAuthorization -> {
            if (error.reason == EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_IDENTIFIER_OR_CODE
                || error.reason == EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_CODE ) {
                
                /* wrong or expired code — re-enter it, resend with challengeEmail, or change the email with identify */
            }
            /* error.nextActions contains NextAction.ConfirmSignup once the email is verified */
        }
        EmbeddedAuthError.TooManyWrongOtpAttempts -> { /* restart with authorize() */ }
        else -> { /* other terminal error */ }
    }
}

// 6. Create the account. Returns Credentials.
try {
    val credentials = embedded.confirmSignup().await()
    // credentials.accessToken, credentials.idToken, ...
} catch (e: EmbeddedAuthException) {
    when (e.error) {
        is EmbeddedAuthError.InsufficientAuthorization -> { /* the tenant requires MFA — continue with error.nextActions */ }
        EmbeddedAuthError.InvalidRequest -> { /* the account couldn't be created — restart with authorize() */ }
        EmbeddedAuthError.NoEligibleFactors -> { /* MFA is required but the new user has no factor */ }
        else -> { /* other terminal error */ }
    }
}
```

For phone, call `identify("+15551234567", IdentifierType.PHONE)`, then
`challengePhone(index, deliveryMethod)` with the values from `NextAction.ChallengePhone`. The other
steps are the same.

## Signup with a password

When the connection collects a password, the account is created with it in the last step. The server offers
`NextAction.ConfirmSignup` with its `password` set. If `ConfirmSignup.passkey` is also set, the user can choose a passkey
instead of the password, see [Signup with a passkey](signup-passkey.md):

- `password == null`: the connection doesn't collect a password. Don't ask for one.
- `password != null`: show a password field. When `password.required` is `true` the user must enter one, unless they
  create a passkey instead.
  `password.complexity` has the advisory rules to show: `minLength` and the `characterTypes` that are all required.

`NextAction.Signup.passwordRequirement` (`NONE`, `OPTIONAL` or `REQUIRED`) announces this earlier, so the first
screen can tell the user a password is coming. The SDK keeps it for the flow, so you don't have to carry it to
the confirm step.

```kotlin
try {
    val credentials = embedded.confirmSignup(password).await()
} catch (e: EmbeddedAuthException) {
    val error = e.error as? EmbeddedAuthError.InsufficientAuthorization ?: throw e
    when (error.reason) {
        EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_REQUIRED -> { /* ask for a password and call confirmSignup(password) again */ }
        EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_NOT_ACCEPTED -> { /* the connection has no password: call confirmSignup() */ }
        EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PASSWORD -> { /* the password policy rejected it: ask for another one */ }
        else -> { /* other error cases */ }
    }
}
```

- An empty password counts as none.
- A password can be at most 2048 characters. The SDK doesn't check this, and a longer one is rejected with the terminal
  `EmbeddedAuthError.InvalidRequest`, which ends the flow, so limit the field in your UI.
- The SDK sends the password as it is and the server decides. A missing required password completes with
  `PASSWORD_REQUIRED`, and a password sent to a connection that doesn't collect one with `PASSWORD_NOT_ACCEPTED`.
  Each keeps the flow open, so call `confirmSignup` again. To avoid the round trip, check `ConfirmSignup.password`
  in your UI: `null` means no password field, and `required` means the field is mandatory unless the user creates a passkey
  (see [Signup with a passkey](signup-passkey.md)).
- The SDK doesn't check the password against `complexity`. The server applies the connection's full password policy,
  which can include rules the complexity doesn't list, so a password that meets it can still be rejected with
  `INVALID_PASSWORD`. A rejected password keeps the flow open: `nextActions` offer `ConfirmSignup` again.

<details>
  <summary>Using callbacks</summary>

```kotlin
embedded.signup()
    .start(object : Callback<Void?, EmbeddedAuthException> {
        override fun onSuccess(result: Void?) { }
        override fun onFailure(error: EmbeddedAuthException) { /* continuation → identify */ }
    })

embedded.confirmSignup(password)
    .start(object : Callback<Credentials, EmbeddedAuthException> {
        override fun onSuccess(result: Credentials) { /* account created and signed in */ }
        override fun onFailure(error: EmbeddedAuthException) { /* branch on error.error as in the coroutine sample */ }
    })
```
</details>

<details>
  <summary>Using Java</summary>

```java
Auth0 auth0 = Auth0.getInstance("YOUR_CLIENT_ID", "YOUR_DOMAIN");
EmbeddedAuthClient embedded = new EmbeddedAuthClient(auth0);

embedded.signup()
    .start(new Callback<Void, EmbeddedAuthException>() {
        @Override public void onSuccess(Void result) { }
        @Override public void onFailure(@NonNull EmbeddedAuthException e) {
            // continuation → identify(...)
        }
    });

embedded.confirmSignup(password) // or embedded.confirmSignup() without a password
    .start(new Callback<Credentials, EmbeddedAuthException>() {
        @Override public void onSuccess(Credentials credentials) {
            // credentials.getAccessToken()
        }
        @Override public void onFailure(@NonNull EmbeddedAuthException e) {
            // branch on e.getError() as in the coroutine sample
        }
    });
```
</details>

## Custom fields

`confirmSignup` also takes a `customFields` map for the tenant's pre-user-registration Action, and an Action can reject
the signup with a message. See [Auth0 Actions](actions.md). The reasons `PASSWORD_LEAKED` (the password was
found in a breach: ask for another one), `VALIDATION_ERROR` and `CUSTOM_FIELDS_MAX_SIZE_EXCEEDED` also keep the flow
open, so call `confirmSignup` again.
