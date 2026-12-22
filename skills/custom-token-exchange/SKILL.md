---
name: custom-token-exchange
description: Use when adding Custom Token Exchange (exchanging an external or legacy token for Auth0 tokens) to an Android app built with Auth0.Android — exchanging a partner token and saving the resulting credentials.
metadata:
  library_version: 4.3.2
---

# Auth0.Android — Custom Token Exchange

**Minimum version:** 3.3.0 (`organization` parameter from 3.12.0, `actorToken` from 3.19.0).

`AuthenticationAPIClient.customTokenExchange` returns an `AuthenticationRequest`. Audience and scope are builder methods on it, not parameters.

```kotlin
import com.auth0.android.authentication.AuthenticationException
import com.auth0.android.authentication.storage.CredentialsManagerException
import com.auth0.android.callback.Callback
import com.auth0.android.result.Credentials

// `authentication`: AuthenticationAPIClient, `credentialsManager`: SecureCredentialsManager
fun exchange(partnerToken: String) {
    authentication
        .customTokenExchange("urn:acme:legacy-token", partnerToken) // (subjectTokenType, subjectToken)
        .setAudience("https://api.example.com")
        .setScope("openid profile email offline_access")
        .validateClaims()
        .start(object : Callback<Credentials, AuthenticationException> {
            override fun onSuccess(result: Credentials) {
                // saveCredentials throws here, not via onFailure
                try { credentialsManager.saveCredentials(result) }
                catch (e: CredentialsManagerException) { /* exchange succeeded, storage failed: show error */ }
            }
            override fun onFailure(error: AuthenticationException) { /* show error */ }
        })
}
// coroutines (in a suspend fun): authentication.customTokenExchange(...).validateClaims().await()
```

## Gotchas

- Argument order is `(subjectTokenType, subjectToken)`, type first. The legacy `loginWithNativeSocialToken(token, tokenType)` is reversed, and a swap compiles silently.
- Always chain `.validateClaims()` before `start`/`await`. The KDoc marks it mandatory; without it the SDK only logs an error and doesn't validate the ID token.
- `.setScope(...)` replaces the default `openid profile email`, and the SDK does not add `openid` back. Always include `openid`.
- Optional parameters: `customTokenExchange(subjectTokenType, subjectToken, organization = "org_…", actorToken = ActorToken(token, tokenType))`, with `ActorToken` from `com.auth0.android.authentication.request`, for delegation/impersonation. When `actorToken` is sent, Auth0 issues no refresh token even with `offline_access`, so `credentials.refreshToken` is null. The actor is available as `credentials.user.actor`.
- The request's `start` takes only the callback: `.start(callback)`, never `.start(context, callback)`. That form belongs to `WebAuthProvider`.

Tenant setup (client enablement, the Custom Token Exchange Action and profile), `subject_token_type` rules, and CTE error codes are SDK-independent and not covered here.
