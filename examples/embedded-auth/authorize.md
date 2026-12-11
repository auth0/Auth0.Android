### Embedded Authorization (Beta)

> [!IMPORTANT]
> Embedded Authorization is currently in [Beta](https://auth0.com/docs/troubleshoot/product-lifecycle/product-release-stages#beta). Please reach out to Auth0 support to get it enabled for your tenant.


> [!NOTE]
> The Embedded Authorization flow is supported only for **existing users** who have already signed up. It does not work for fresh / new user sign-ups.

The embedded authorization flow (`/e/authorize`) lets your app authenticate users without leaving the app for a browser. The server drives the flow step-by-step: each call completes through an `EmbeddedAuthException` whose typed `error` property (an `EmbeddedAuthError`) tells you whether the flow can continue — and, when it can, carries the next action to take — until the terminal call succeeds and returns `Credentials`.

`EmbeddedAuthError` is a sealed interface. Branch on it with a `when`. The recoverable case, `EmbeddedAuthError.InsufficientAuthorization`, carries the `nextActions` list; the terminal cases do not. `Network` signals the request never reached the server, so the same step is safe to retry; if the retry fails with `NoActiveSession`, the flow had already ended, so restart with `authorize()`.

> [!NOTE]
> The SDK adds PKCE (`S256`) to every embedded flow: `authorize()` sends a new code challenge, and the matching code verifier is sent when the authorization code is exchanged for tokens. Your app doesn't need to do anything.

The flow is served by `EmbeddedAuthClient`, created from an `Auth0` instance:

```kotlin
val account = Auth0.getInstance("YOUR_CLIENT_ID", "YOUR_DOMAIN")
val client = EmbeddedAuthClient(account)
```

#### Start the flow

Call `authorize()` with the connection name. The `scope` defaults to `"openid profile email offline_access"`; pass a custom value if you need a different scope or an `audience`.

```kotlin
try {
    client.authorize("Username-Password-Authentication").await()
} catch (e: EmbeddedAuthException) {
    when (val error = e.error) {
        is EmbeddedAuthError.InsufficientAuthorization -> {
            // Flow is in progress — inspect error.nextActions for the next step.
        }
        else -> {
            // Terminal error — e.g. AccessDenied, SessionExpired, Network.
        }
    }
}
```

With custom scope and audience:

```kotlin
client.authorize(
    connection = "Username-Password-Authentication",
    scope = "openid profile email offline_access",
    audience = "https://api.example.com"
).await()
```

#### Handle next actions

Each non-terminal step throws `EmbeddedAuthException` whose `error` is `EmbeddedAuthError.InsufficientAuthorization`, carrying a list of `NextAction` entries describing what the server will accept next. The list is a *menu*, not a sequence: the server advertises every action valid right now given what the user has enrolled.

The same actions appear whether a factor is the **first factor** or an **MFA second factor** — the server decides which to offer based on the connection and the user's enrollment. For example, `IdentifyPhone` + `ChallengePhone` + `VerifyOtp` can log a user in by SMS/voice as a first factor, and the same `ChallengePhone` + `VerifyOtp` pair can appear later as a step-up second factor after a password. Iterate the menu to build your UI:

```kotlin
val error = exception.error
if (error is EmbeddedAuthError.InsufficientAuthorization) {
    for (action in error.nextActions) {
        when (action) {
            is NextAction.IdentifyEmail       -> { /* show email field, call identify(..., EMAIL) */ }
            is NextAction.IdentifyPhone       -> { /* show phone field, call identify(..., PHONE) */ }
            is NextAction.IdentifyUsername    -> { /* show username field, call identify(..., USERNAME) */ }
            is NextAction.VerifyPassword      -> { /* show password field, call verifyPassword() */ }
            is NextAction.VerifyPasskey       -> { /* run the passkey ceremony with action.requestJson, call verifyPasskey() */ }
            is NextAction.ChallengeEmail      -> { /* send email code, call challengeEmail(action.index) */ }
            is NextAction.ChallengePhone      -> { /* send SMS/voice code, call challengePhone(action.index, ...) */ }
            is NextAction.ChallengePush       -> { /* trigger push, call challengePush(action.index) */ }
            is NextAction.VerifyOtp           -> { /* show OTP field, call verifyOtp() */ }
            is NextAction.VerifyOob           -> { /* poll the pending push, call verifyOob() */ }
            is NextAction.VerifyRecoveryCode  -> { /* show recovery-code field, call verifyRecoveryCode() */ }
            is NextAction.ConfirmRecoveryCode -> { /* show action.newCode, call confirmRecoveryCode() */ }
            is NextAction.EnrollTotp          -> { /* start TOTP enrollment, call enrollTotp() */ }
            is NextAction.ConfirmTotp         -> { /* show action.totp.uri as a QR code, call confirmTotp(code) */ }
            is NextAction.EnrollPhone         -> { /* pick from action.deliveryMethods, call enrollPhone(phone, method) */ }
            is NextAction.EnrollPush          -> { /* show the store links, call enrollPush() */ }
            is NextAction.EnrollRecoveryCode  -> { /* call enrollRecoveryCode() */ }
            is NextAction.Unknown             -> { /* unsupported — skip or show disabled */ }
        }
    }
}
```

See the dedicated examples for each factor: [Username & Password](password-authorize.md), [Passkey](passkey.md), [Phone OTP (SMS/Voice)](phone-authorize.md), [Push (OOB)](push-oob-polling.md), [TOTP](totp.md), [Recovery Code](recovery-code.md), and [MFA enrollment](mfa-enrollment.md).

#### Identify the user

`identify()` takes the identifier and its `IdentifierType`. When `authorize()` returns a continuation with `NextAction.IdentifyEmail`, submit an email:

```kotlin
try {
    client.identify("jane@example.com", IdentifierType.EMAIL).await()
} catch (e: EmbeddedAuthException) {
    val error = e.error
    if (error is EmbeddedAuthError.InsufficientAuthorization) {
        // Continue with error.nextActions (e.g. ChallengeEmail or VerifyOtp).
    }
}
```

When `NextAction.IdentifyPhone` is present, submit a phone number instead — the server then continues with a `ChallengePhone` action (see [Phone OTP](phone-authorize.md)):

```kotlin
client.identify("+15550001234", IdentifierType.PHONE).await()
```

#### Request an email challenge

When `NextAction.ChallengeEmail` is present, ask the server to send a one-time code:

```kotlin
// action.index selects which email authenticator to challenge (0 if not specified by the server).
client.challengeEmail(action.index).await()
```

#### Verify the one-time code

`verifyOtp` is a terminal step. On success, it returns `Credentials` directly without throwing:

```kotlin
val credentials = client.verifyOtp(
    code = "123456",
    type = OtpType.OOB   // OOB for email and SMS/voice codes; TOTP for authenticator-app codes
).await()

// credentials.accessToken, credentials.idToken, etc. are now available.
```

If the server still requires further steps it throws `EmbeddedAuthException` whose `error` is `EmbeddedAuthError.InsufficientAuthorization`, just like the earlier steps. A wrong code comes back as that same continuation — the flow is still recoverable, so re-prompt and retry with the `nextActions` the case carries. The continuation's `reason` tells you *why* the previous input was rejected, so you can show a precise message before re-prompting:

```kotlin
val error = exception.error
if (error is EmbeddedAuthError.InsufficientAuthorization) {
    val message = when (error.reason) {
        EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_CODE ->
            "That code was incorrect. Try again."
        EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_IDENTIFIER_OR_CODE ->
            "That identifier or code was incorrect. Try again."
        EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_IDENTIFIER_OR_PASSWORD ->
            "That username or password was incorrect. Try again."
        EmbeddedAuthError.InsufficientAuthorization.Reason.NONE ->
            null // plain step-forward — no rejection to report
        EmbeddedAuthError.InsufficientAuthorization.Reason.AUTHORIZATION_PENDING,
        EmbeddedAuthError.InsufficientAuthorization.Reason.SLOW_DOWN ->
            null // push polling only — see push-oob-polling.md
    }
    // Re-prompt using error.nextActions, optionally surfacing `message`.
}
```


#### Terminal errors

Some errors end the flow and must not be retried without restarting from `authorize()`:

```kotlin
when (e.error) {
    EmbeddedAuthError.TooManyWrongOtpAttempts -> { /* too many wrong codes — flow denied */ }
    EmbeddedAuthError.TooManyResendAttempts   -> { /* too many codes sent to this identifier — restart the flow */ }
    EmbeddedAuthError.ChallengeExpired        -> { /* the code expired — restart the flow */ }
    EmbeddedAuthError.AccessDenied            -> { /* denied for another reason — do not retry; an Action's message is in e.customErrorMessage */ }
    EmbeddedAuthError.AuthorizationRejected   -> { /* user rejected or canceled (e.g. denied the push) */ }
    EmbeddedAuthError.NoEligibleFactors       -> { /* no eligible factors — send the user to enroll one, then restart */ }
    EmbeddedAuthError.TooManyAuthenticators   -> { /* the user has the maximum number of authenticators — no new factor */ }
    EmbeddedAuthError.ConsentRequired         -> { /* additional consent required before continuing */ }
    EmbeddedAuthError.PasswordLeaked          -> { /* breached password — user must reset it, then restart */ }
    EmbeddedAuthError.NoNextSteps             -> { /* no further action available — restart the flow */ }
    EmbeddedAuthError.TooManyAttempts         -> { /* rate-limited by attack protection */ }
    EmbeddedAuthError.TooManyLogins           -> { /* too many login attempts */ }
    EmbeddedAuthError.IpBlocked               -> { /* suspicious-IP throttling blocked this IP */ }
    EmbeddedAuthError.SessionExpired          -> { /* the grant expired — restart via authorize() */ }
    EmbeddedAuthError.InvalidRequest          -> { /* malformed request — integration fault, fix and restart */ }
    EmbeddedAuthError.Network                 -> { /* transient — retry the same step; on NoActiveSession restart with authorize() */ }
    else                                      -> { /* Unknown/unclassified — inspect e.code and e.description */ }
}
```

<details>
  <summary>Using Java</summary>

```java
Auth0 account = Auth0.getInstance("YOUR_CLIENT_ID", "YOUR_DOMAIN");
EmbeddedAuthClient client = new EmbeddedAuthClient(account);

client
    .authorize("Username-Password-Authentication")
    .start(new Callback<Void, EmbeddedAuthException>() {
        @Override
        public void onSuccess(Void result) { }

        @Override
        public void onFailure(@NonNull EmbeddedAuthException e) {
            if (e.getError() instanceof EmbeddedAuthError.InsufficientAuthorization ia) {
                for (NextAction action : ia.getNextActions()) {
                    // Handle each action.
                }
            }
        }
    });

// Terminal step
client
    .verifyOtp("123456", OtpType.OOB)
    .start(new Callback<Credentials, EmbeddedAuthException>() {
        @Override
        public void onSuccess(Credentials credentials) {
            // Authenticated.
        }

        @Override
        public void onFailure(@NonNull EmbeddedAuthException e) { }
    });
```
</details>
