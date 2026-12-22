---
name: organizations
description: Use when adding Auth0 Organizations to an Android app built with Auth0.Android — org login, accepting invitation links, and reading org_id.
metadata:
  library_version: 4.3.2
---

# Auth0.Android — Organizations

**Minimum version:** 2.1.0 (`withOrganization` and `withInvitationUrl`). The snippet's `Auth0.getInstance(context)` needs 3.0.0; on 2.x use `Auth0(context)`.

Org login and invitations both go through the `WebAuthProvider` builder.

```kotlin
val account = Auth0.getInstance(context) // reads com_auth0_client_id / com_auth0_domain from strings.xml

WebAuthProvider.login(account)
    .withOrganization("org_abc123")
    .start(context, callback)

// invitation: the https link that opened the app (App Link on your Application Login URI)
intent?.data?.let { uri ->
    WebAuthProvider.login(account)
        .withInvitationUrl(uri.toString())
        .start(context, callback)
}

// in onSuccess(credentials)
val orgId = credentials.user.getExtraInfo()["org_id"] as? String
```

## Gotchas

- Invitation links arrive on your Application Login URI host (https). Register an App Link intent-filter for that host and path, not for the Auth0 domain, and don't drop links whose host isn't the tenant domain.
- The SDK checks the ID token against what you passed to `withOrganization`: a value starting with `org_` must equal the `org_id` claim, any other value is treated as an organization name and its lowercase form must equal `org_name`. A missing or different claim fails the login (`OrgClaimMissingException`, `OrgClaimMismatchException`, `OrgNameClaimMissingException`, `OrgNameClaimMismatchException`).
- `withInvitationUrl` needs both the `organization` and `invitation` query parameters in the URL, or the callback fails with `a0.invalid_invitation_url`. It sets the organization itself and takes precedence over `withOrganization`, so don't call both.
- Read `org_id` from `credentials.user.getExtraInfo()`, not by Base64-decoding the ID token.
- Keep the domain and client ID in `strings.xml`; don't copy them into Kotlin constants or rewrite `com_auth0_domain`.

Tenant setup (application organization settings, connections, invitation prerequisites), the invitation link format, and `org_id`/`org_name` token semantics are SDK-independent and not covered here.
