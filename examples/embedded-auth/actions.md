# Auth0 Actions: custom errors and signup custom fields

An Auth0 Action can deny a login or signup, or reject it with a message for the user. The SDK exposes what the Action
set on `EmbeddedAuthException`:

- `customErrorMessage`: the message the Action set, or `null`.
- `customErrorCode`: the error code the Action set, or `null`.

Either can be absent. A post-login deny never sends a code; a post-login validation error and a signup deny or
validation error can send one. Empty values are `null`. When a post-login Action's `setPrimaryUser` target is missing,
blocked or not linked, the flow ends with `AccessDenied` and `description == "denied"`, and `customErrorMessage` holds
the reason the server gives instead of a message from the Action. Show the message to the user. Don't log the message, the code or the custom field values.

## After login (post-login Action)

- `api.access.deny` ends the flow with `EmbeddedAuthError.AccessDenied` and `description == "denied"`.
- `api.validation.error` ends the flow with `EmbeddedAuthError.AccessDenied` and `description == "validation_error"`.

Both are terminal: start a new flow with `authorize`.

```kotlin
try {
    val credentials = embedded.verifyPassword(password).await()
} catch (e: EmbeddedAuthException) {
    when (e.error) {
        EmbeddedAuthError.AccessDenied -> {
            val message = e.customErrorMessage ?: "Access was denied."
            /* show message; the flow has ended */
        }
        else -> { /* other error cases */ }
    }
}
```

<details>
  <summary>Using callbacks</summary>

```kotlin
embedded.verifyPassword(password)
    .start(object : Callback<Credentials, EmbeddedAuthException> {
        override fun onSuccess(result: Credentials) { /* signed in */ }
        override fun onFailure(error: EmbeddedAuthException) {
            if (error.error == EmbeddedAuthError.AccessDenied) {
                val message = error.customErrorMessage ?: "Access was denied."
                /* show message; the flow has ended */
            }
        }
    })
```
</details>

<details>
  <summary>Using Java</summary>

```java
embedded.verifyPassword(password)
    .start(new Callback<Credentials, EmbeddedAuthException>() {
        @Override public void onSuccess(Credentials credentials) { /* signed in */ }
        @Override public void onFailure(@NonNull EmbeddedAuthException e) {
            if (e.getError() == EmbeddedAuthError.AccessDenied.INSTANCE) {
                String message = e.getCustomErrorMessage() != null ? e.getCustomErrorMessage() : "Access was denied.";
                // show message; the flow has ended
            }
        }
    });
```
</details>

## At signup (pre-user-registration Action)

- `api.validation.error` completes `confirmSignup` with `EmbeddedAuthError.InsufficientAuthorization` and
  `Reason.VALIDATION_ERROR`. The flow stays open and `ConfirmSignup` is offered again: show `customErrorMessage`, let
  the user fix the input and call `confirmSignup` again.
- `api.access.deny` ends the flow with `EmbeddedAuthError.AccessDenied` and `description == "denied"`.

```kotlin
try {
    val credentials = embedded.confirmSignup(password, customFields).await()
} catch (e: EmbeddedAuthException) {
    when (val error = e.error) {
        is EmbeddedAuthError.InsufficientAuthorization -> when (error.reason) {
            EmbeddedAuthError.InsufficientAuthorization.Reason.VALIDATION_ERROR -> {
                /* show e.customErrorMessage and call confirmSignup again */
            }
            else -> { /* other reasons */ }
        }
        EmbeddedAuthError.AccessDenied -> { /* show e.customErrorMessage; the flow has ended */ }
        else -> { /* other error cases */ }
    }
}
```

<details>
  <summary>Using callbacks</summary>

```kotlin
embedded.confirmSignup(password, customFields)
    .start(object : Callback<Credentials, EmbeddedAuthException> {
        override fun onSuccess(result: Credentials) { /* account created and signed in */ }
        override fun onFailure(error: EmbeddedAuthException) {
            val reason = (error.error as? EmbeddedAuthError.InsufficientAuthorization)?.reason
            if (reason == EmbeddedAuthError.InsufficientAuthorization.Reason.VALIDATION_ERROR) {
                /* show error.customErrorMessage and call confirmSignup again */
            }
        }
    })
```
</details>

<details>
  <summary>Using Java</summary>

```java
embedded.confirmSignup(password, customFields)
    .start(new Callback<Credentials, EmbeddedAuthException>() {
        @Override public void onSuccess(Credentials credentials) { /* account created and signed in */ }
        @Override public void onFailure(@NonNull EmbeddedAuthException e) {
            if (e.getError() instanceof EmbeddedAuthError.InsufficientAuthorization
                    && ((EmbeddedAuthError.InsufficientAuthorization) e.getError()).getReason()
                        == EmbeddedAuthError.InsufficientAuthorization.Reason.VALIDATION_ERROR) {
                // show e.getCustomErrorMessage() and call confirmSignup again
            }
        }
    });
```
</details>

## Custom fields

Both `confirmSignup` overloads take an optional `customFields: Map<String, String>`. The SDK sends it as
`custom_fields` and omits it when the map is empty. It doesn't check the fields; the server does.

```kotlin
val customFields = mapOf("ulp_name" to "Jane", "ulp_plan" to "pro")

val withPassword = embedded.confirmSignup(password, customFields).await()
val withoutPassword = embedded.confirmSignup(customFields = customFields).await()
val withPasskey = embedded.confirmSignup(PasskeyRegistration(registrationJson), customFields).await()
```

<details>
  <summary>Using callbacks</summary>

```kotlin
embedded.confirmSignup(PasskeyRegistration(registrationJson), customFields)
    .start(object : Callback<Credentials, EmbeddedAuthException> {
        override fun onSuccess(result: Credentials) { /* account created and signed in */ }
        override fun onFailure(error: EmbeddedAuthException) { /* branch on error.error as above */ }
    })
```
</details>

<details>
  <summary>Using Java</summary>

```java
Map<String, String> customFields = new HashMap<>();
customFields.put("ulp_name", "Jane");

Callback<Credentials, EmbeddedAuthException> callback = new Callback<Credentials, EmbeddedAuthException>() {
    @Override public void onSuccess(Credentials credentials) { /* account created and signed in */ }
    @Override public void onFailure(@NonNull EmbeddedAuthException e) { /* branch on e.getError() as above */ }
};

embedded.confirmSignup(password, customFields).start(callback);                                    // password
embedded.confirmSignup(null, customFields).start(callback);                                        // no password
embedded.confirmSignupWithPasskey(new PasskeyRegistration(registrationJson), customFields).start(callback); // passkey
```
</details>

Limits the server enforces:

- At most 100 fields, 1000 UTF-16 units per value, and a total size of keys and values of at most 6000. Going over any
  of these completes with `Reason.CUSTOM_FIELDS_MAX_SIZE_EXCEEDED`; the flow stays open, so call `confirmSignup` again
  with fewer or shorter fields.
- A key with control, line-separator or bidirectional characters, or a value with a null character, ends the flow with
  `EmbeddedAuthError.InvalidRequest`; start a new flow with `authorize`.

Don't put credentials in custom fields.
