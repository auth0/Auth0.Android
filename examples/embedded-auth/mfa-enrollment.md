# MFA Enrollment (TOTP, Phone, Push, Recovery Code)

## What it is

During login the server can ask the user to enroll a factor. It does this when the tenant's MFA
policy requires it and the user has no factor yet. The factors it offers arrive as
`NextAction`s, and the user picks one.

While an enrollment is pending, the enroll actions are offered again after the confirm action,
so the user can switch factor.

## Requirements

- MFA enrollment is enabled for your tenant, and the server supports the factor.
- The default `capabilities` of `authorize` already declare every enrollment capability. To
  leave a factor out, pass a `capabilities` set without it.
- The recovery-code step needs both `ENROLL_RECOVERY_CODE` and `CONFIRM_RECOVERY_CODE`. Both are in
  the defaults. If either is missing, the server skips this step.

```kotlin
embedded.authorize(
    connection = "Username-Password-Authentication",
    capabilities = setOf(
        EmbeddedCapability.IDENTIFY_EMAIL,
        EmbeddedCapability.VERIFY_PASSWORD,
        EmbeddedCapability.ENROLL_TOTP,
        EmbeddedCapability.CONFIRM_TOTP,
        EmbeddedCapability.VERIFY_OTP
    )
).await()
```

## Pick a factor

| `NextAction` | Call | What follows |
|---|---|---|
| `EnrollTotp` | `enrollTotp()` | `ConfirmTotp`, then `confirmTotp(code)` |
| `EnrollPhone` | `enrollPhone(phone, deliveryMethod)` | `VerifyOtp`, then `verifyOtp(code, OtpType.OOB)` |
| `EnrollPush` | `enrollPush()` | `VerifyOob`, then poll `verifyOob()` |
| `EnrollRecoveryCode` | `enrollRecoveryCode()` | `ConfirmRecoveryCode`, then `confirmRecoveryCode()` |

Every enroll call continues the flow. It never returns `Credentials`. When the call succeeds, it
completes by throwing an `EmbeddedAuthException` whose `error` is
`EmbeddedAuthError.InsufficientAuthorization`, carrying the next actions. For terminal errors, see
[Errors](#errors).

The examples below use this helper to read a next action out of that error.

```kotlin
val embedded = EmbeddedAuthClient(Auth0.getInstance("YOUR_CLIENT_ID", "YOUR_DOMAIN"))

private inline fun <reified T : NextAction> EmbeddedAuthException.nextAction(): T? =
    (error as? EmbeddedAuthError.InsufficientAuthorization)
        ?.nextActions?.filterIsInstance<T>()?.firstOrNull()
```

## TOTP

1. Call `enrollTotp()`. The next actions start with `ConfirmTotp`.
2. `ConfirmTotp.totp` is a `TotpUri`. Show `totp.uri` as a QR code, or open it with
   `Intent(Intent.ACTION_VIEW, Uri.parse(totp.uri))`. Catch `ActivityNotFoundException`: when no installed app
   handles `otpauth://`, for example because the authenticator app is on another device, fall back to the QR
   code. Or show `totp.secret` for manual entry. Use `totp.issuer` and
   `totp.accountName` to label the setup screen. The SDK reads `secret`, `issuer` and `accountName` from the URI, so you don't
   need to parse it yourself. Each can be `null` when the URI doesn't carry it.
3. Call `confirmTotp(code)` with the code from the authenticator app. It returns `Credentials`.

```kotlin
val confirm = try {
    embedded.enrollTotp().await()
    return
} catch (e: EmbeddedAuthException) {
    e.nextAction<NextAction.ConfirmTotp>() ?: throw e
}

// Show confirm.totp.uri as a QR code, or open it in an authenticator app.
try {
    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(confirm.totp.uri)))
} catch (e: ActivityNotFoundException) {
    // No authenticator app on this device: show the QR code or the secret instead.
}
// Or show confirm.totp.secret for manual entry.
// Label the screen with confirm.totp.issuer and confirm.totp.accountName (each can be null).

try {
    val credentials = embedded.confirmTotp("123456").await()
    // credentials.accessToken, credentials.idToken, ...
} catch (e: EmbeddedAuthException) {
    when (val error = e.error) {
        is EmbeddedAuthError.InsufficientAuthorization -> when (error.reason) {
            EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_CODE -> { /* wrong code, re-prompt */ }
            else -> { /* e.g. only EnrollRecoveryCode is offered, see Recovery code */ }
        }
        EmbeddedAuthError.TooManyWrongOtpAttempts -> { /* too many wrong codes */ }
        else -> { /* other terminal error */ }
    }
}
```

<details>
  <summary>Using callbacks</summary>

```kotlin
embedded.enrollTotp().start(object : Callback<Void?, EmbeddedAuthException> {
    override fun onSuccess(result: Void?) { }
    override fun onFailure(error: EmbeddedAuthException) {
        val confirm = error.nextAction<NextAction.ConfirmTotp>() ?: return
        // Show confirm.totp.uri as a QR code, or confirm.totp.secret for manual entry.
        // Label the screen with confirm.totp.issuer and confirm.totp.accountName (each can be null).
    }
})

embedded.confirmTotp("123456").start(object : Callback<Credentials, EmbeddedAuthException> {
    override fun onSuccess(result: Credentials) {
        // result.accessToken
    }
    override fun onFailure(error: EmbeddedAuthException) { }
})
```
</details>

<details>
  <summary>Using Java</summary>

```java
Auth0 auth0 = Auth0.getInstance("YOUR_CLIENT_ID", "YOUR_DOMAIN");
EmbeddedAuthClient embedded = new EmbeddedAuthClient(auth0);

embedded.enrollTotp()
    .start(new Callback<Void, EmbeddedAuthException>() {
        @Override public void onSuccess(Void result) { }
        @Override public void onFailure(@NonNull EmbeddedAuthException e) {
            if (!(e.getError() instanceof EmbeddedAuthError.InsufficientAuthorization pending)) {
                return; // terminal: inspect e.getError()
            }
            for (NextAction action : pending.getNextActions()) {
                if (action instanceof NextAction.ConfirmTotp confirm) {
                    // Show confirm.getTotp().getUri() as a QR code, or confirm.getTotp().getSecret() for manual entry.
                    // Label the screen with confirm.getTotp().getIssuer() and confirm.getTotp().getAccountName() (each can be null).
                    break;
                }
            }
        }
    });

embedded.confirmTotp("123456")
    .start(new Callback<Credentials, EmbeddedAuthException>() {
        @Override public void onSuccess(Credentials credentials) {
            // credentials.getAccessToken()
        }
        @Override public void onFailure(@NonNull EmbeddedAuthException e) { }
    });
```
</details>

## Phone

1. Call `enrollPhone(phone, deliveryMethod)` with a method from `EnrollPhone.deliveryMethods`.
2. The server sends a code and offers `VerifyOtp` with the channel (`SMS` or `VOICE`) and a masked
   number. The enroll actions are offered again after it.
3. Call `verifyOtp(code, OtpType.OOB)` to confirm. `OtpType.TOTP` during a phone enrollment ends the
   flow with `InvalidRequest`.

Two rejections keep the flow open with the enroll actions:

- A rejected number completes with `Reason.INVALID_PHONE`.
- A reached message limit completes with `Reason.TOO_MANY_REQUESTS`.

A delivery method the tenant didn't enable ends the flow with `InvalidRequest`. Phone isn't offered
for enrollment after an SMS or voice primary login.

```kotlin
// offered is the EmbeddedAuthException that carried the EnrollPhone action.
val enrollPhone = offered.nextAction<NextAction.EnrollPhone>() ?: return
val method = enrollPhone.deliveryMethods.firstOrNull() ?: PhoneDeliveryMethod.TEXT

try {
    embedded.enrollPhone("+15550123456", method).await()
} catch (e: EmbeddedAuthException) {
    val error = e.error
    if (error is EmbeddedAuthError.InsufficientAuthorization) {
        when (error.reason) {
            EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PHONE -> { /* ask for another number */ }
            EmbeddedAuthError.InsufficientAuthorization.Reason.TOO_MANY_REQUESTS -> { /* message limit reached */ }
            else -> {
                val verify = e.nextAction<NextAction.VerifyOtp>()
                // Show verify.channel and the masked verify.identifier, then ask for the code.
            }
        }
    }
}

try {
    val credentials = embedded.verifyOtp(code = "123456", type = OtpType.OOB).await()
    // credentials.accessToken, credentials.idToken, ...
} catch (e: EmbeddedAuthException) {
    when (e.error) {
        is EmbeddedAuthError.InsufficientAuthorization -> { /* wrong code or recovery-code step, re-check nextActions */ }
        EmbeddedAuthError.TooManyWrongOtpAttempts -> { /* too many wrong codes */ }
        else -> { /* other terminal error */ }
    }
}
```

<details>
  <summary>Using callbacks</summary>

```kotlin
embedded.enrollPhone("+15550123456", PhoneDeliveryMethod.TEXT)
    .start(object : Callback<Void?, EmbeddedAuthException> {
        override fun onSuccess(result: Void?) { }
        override fun onFailure(error: EmbeddedAuthException) {
            // continuation: VerifyOtp for the masked number, or INVALID_PHONE / TOO_MANY_REQUESTS
        }
    })

embedded.verifyOtp("123456", OtpType.OOB)
    .start(object : Callback<Credentials, EmbeddedAuthException> {
        override fun onSuccess(result: Credentials) {
            // result.accessToken
        }
        override fun onFailure(error: EmbeddedAuthException) { }
    })
```
</details>

<details>
  <summary>Using Java</summary>

```java
embedded.enrollPhone("+15550123456", PhoneDeliveryMethod.TEXT)
    .start(new Callback<Void, EmbeddedAuthException>() {
        @Override public void onSuccess(Void result) { }
        @Override public void onFailure(@NonNull EmbeddedAuthException e) {
            // continuation: VerifyOtp for the masked number, or INVALID_PHONE / TOO_MANY_REQUESTS
        }
    });

embedded.verifyOtp("123456", OtpType.OOB)
    .start(new Callback<Credentials, EmbeddedAuthException>() {
        @Override public void onSuccess(Credentials credentials) {
            // credentials.getAccessToken()
        }
        @Override public void onFailure(@NonNull EmbeddedAuthException e) { }
    });
```
</details>

## Push

1. Call `enrollPush()`. The next actions carry a `VerifyOob` with a `uri`.
2. Show `VerifyOob.uri` as a QR code for the push app to scan. Treat it as an opaque string. `EnrollPush.appName`
   is the app's display name, and `EnrollPush.appleAppLink` and `EnrollPush.googleAppLink` hold its store links.
   Each of them can be `null`.
3. Poll with `verifyOob()`, as for a push challenge. See [push-oob-polling.md](push-oob-polling.md).
4. If a poll completes with `Reason.ENROLLMENT_EXPIRED`, the QR code expired, or the enrollment was replaced or no
   longer exists. The next actions offer enrollment again, so call `enrollPush()` for a new QR code.

```kotlin
val oob = try {
    embedded.enrollPush().await()
    return
} catch (e: EmbeddedAuthException) {
    e.nextAction<NextAction.VerifyOob>() ?: throw e
}

// Show oob.uri as a QR code for the push app, then wait oob.pollInMs and poll.
delay(oob.pollInMs.toLong())
val credentials = embedded.verifyOob().await()
```

<details>
  <summary>Using callbacks</summary>

```kotlin
embedded.enrollPush().start(object : Callback<Void?, EmbeddedAuthException> {
    override fun onSuccess(result: Void?) { }
    override fun onFailure(error: EmbeddedAuthException) {
        val oob = error.nextAction<NextAction.VerifyOob>() ?: return
        // Show oob.uri as a QR code, then poll verifyOob() after oob.pollInMs.
    }
})
```
</details>

<details>
  <summary>Using Java</summary>

```java
embedded.enrollPush()
    .start(new Callback<Void, EmbeddedAuthException>() {
        @Override public void onSuccess(Void result) { }
        @Override public void onFailure(@NonNull EmbeddedAuthException e) {
            if (!(e.getError() instanceof EmbeddedAuthError.InsufficientAuthorization pending)) {
                return; // terminal: inspect e.getError()
            }
            for (NextAction action : pending.getNextActions()) {
                if (action instanceof NextAction.VerifyOob oob) {
                    // Show oob.getUri() as a QR code, then poll verifyOob() after oob.getPollInMs().
                    break;
                }
            }
        }
    });
```
</details>

## Recovery code after the first enrollment

After the first enrollment (TOTP or phone) is confirmed, the server may ask for a recovery code. It
does this when the tenant has recovery codes enabled and the user has none. In that case the
confirm call doesn't return `Credentials`. It continues with only `EnrollRecoveryCode`.

1. Call `enrollRecoveryCode()`. The next actions carry `ConfirmRecoveryCode` with the new code.
2. Show `ConfirmRecoveryCode.newCode` to the user.
3. Call `confirmRecoveryCode()`. It returns `Credentials`.

Errors in this step end the flow.

```kotlin
val confirm = try {
    embedded.enrollRecoveryCode().await()
    return
} catch (e: EmbeddedAuthException) {
    e.nextAction<NextAction.ConfirmRecoveryCode>() ?: throw e
}

// Show confirm.newCode so the user can save it.

val credentials = embedded.confirmRecoveryCode().await()
// credentials.accessToken, credentials.idToken, ...
```

<details>
  <summary>Using callbacks</summary>

```kotlin
embedded.enrollRecoveryCode().start(object : Callback<Void?, EmbeddedAuthException> {
    override fun onSuccess(result: Void?) { }
    override fun onFailure(error: EmbeddedAuthException) {
        val confirm = error.nextAction<NextAction.ConfirmRecoveryCode>() ?: return
        // Show confirm.newCode, then call confirmRecoveryCode().
    }
})

embedded.confirmRecoveryCode().start(object : Callback<Credentials, EmbeddedAuthException> {
    override fun onSuccess(result: Credentials) {
        // result.accessToken
    }
    override fun onFailure(error: EmbeddedAuthException) { }
})
```
</details>

<details>
  <summary>Using Java</summary>

```java
embedded.enrollRecoveryCode()
    .start(new Callback<Void, EmbeddedAuthException>() {
        @Override public void onSuccess(Void result) { }
        @Override public void onFailure(@NonNull EmbeddedAuthException e) {
            if (!(e.getError() instanceof EmbeddedAuthError.InsufficientAuthorization pending)) {
                return; // terminal: inspect e.getError()
            }
            for (NextAction action : pending.getNextActions()) {
                if (action instanceof NextAction.ConfirmRecoveryCode confirm) {
                    // Show confirm.getNewCode(), then acknowledge:
                    embedded.confirmRecoveryCode()
                        .start(new Callback<Credentials, EmbeddedAuthException>() {
                            @Override public void onSuccess(Credentials credentials) {
                                // credentials.getAccessToken()
                            }
                            @Override public void onFailure(@NonNull EmbeddedAuthException ex) { }
                        });
                    break;
                }
            }
        }
    });
```
</details>

## Errors

| Outcome | SDK result | Flow |
|---|---|---|
| Wrong code | `InsufficientAuthorization` with `Reason.INVALID_CODE`, same next actions | Stays open |
| Too many wrong codes | `TooManyWrongOtpAttempts` | Ends |
| Rejected phone number | `InsufficientAuthorization` with `Reason.INVALID_PHONE` | Stays open |
| Message limit reached | `InsufficientAuthorization` with `Reason.TOO_MANY_REQUESTS` | Stays open |
| Push enrollment QR code expired, or the enrollment was replaced | `InsufficientAuthorization` with `Reason.ENROLLMENT_EXPIRED`, enroll actions offered again | Stays open |
| `unknown_error` from the server | `InsufficientAuthorization` with `Reason.NONE` | Stays open |
| Too many authenticators | `AccessDenied`, with `EmbeddedAuthException.description == "too_many_authenticators"` | Ends |
| No factor the user can enroll | `NoEligibleFactors` | Ends |
| Delivery method the tenant didn't enable | `InvalidRequest` | Ends |
| `OtpType.TOTP` during a phone enrollment | `InvalidRequest` | Ends |
| Other enrollment failures | `NoNextSteps` | Ends |
| Network failure | `Network` | Stays open, session kept |
| No flow in progress | `NoActiveSession` | Restart with `authorize()` |

Errors in the recovery-code step end the flow.

## Limitations

- Enrollment requested by a post-login Action's flexible-factor step isn't supported by the server
  yet. It ends the flow with `NoNextSteps`.

## Security

Never log `ConfirmTotp.totp` (its `uri`, `secret`, `issuer` and `accountName`), `VerifyOob.uri` or `ConfirmRecoveryCode.newCode`.
The SDK masks them in `toString`.
