## Auth Tab


Auth Tab uses [`AuthTabIntent`](https://developer.android.com/reference/androidx/browser/auth/AuthTabIntent) from `androidx.browser` to open the authentication flow in a dedicated browser tab and deliver the result back to your app. It supports two kinds of redirect: an HTTPS redirect, whose ownership the browser verifies through [Digital Asset Links](https://developer.android.com/training/app-links/verify-android-applinks) so that only your app can receive the callback, and a custom URI scheme. A custom scheme is **not** exclusive to one app — another app can register the same scheme and intercept the callback — so prefer an HTTPS (App Links) redirect when interception resistance matters.

Requires `androidx.browser` 1.9.0+ and a browser that supports Auth Tab on the device. On unsupported browsers, the SDK automatically falls back to a regular Custom Tab.

> [!NOTE]
> `withAuthTab()` and `withTrustedWebActivity()` are mutually exclusive. If both are set on the same builder, TWA takes precedence and Auth Tab will not be used. They rely on different underlying launch mechanisms and cannot be combined.

```kotlin
WebAuthProvider.login(account)
    .withAuthTab()
    .start(this, callback)
```

<details>
<summary>Using async/await</summary>

```kotlin
WebAuthProvider.login(account)
    .withAuthTab()
    .await(this)
```
</details>

<details>
  <summary>Using Java</summary>

```java
WebAuthProvider.login(account)
    .withAuthTab()
    .start(this, callback);
```
</details>

Auth Tab can also be used for logout:

```kotlin
WebAuthProvider.logout(account)
    .withAuthTab()
    .start(this, logoutCallback)
```

<details>
  <summary>Using Java</summary>

```java
WebAuthProvider.logout(account)
    .withAuthTab()
    .start(this, logoutCallback);
```
</details>

### Using an HTTPS (App Links) redirect

Set the scheme to `https` to receive the callback through a verified Android App Link. The SDK passes the redirect host and path to the browser, which completes the Auth Tab only after it verifies that your app owns the domain.

```kotlin
WebAuthProvider.login(account)
    .withScheme("https")
    .withAuthTab()
    .start(this, callback)
```

<details>
<summary>Using async/await</summary>

```kotlin
WebAuthProvider.login(account)
    .withScheme("https")
    .withAuthTab()
    .await(this)
```
</details>

<details>
  <summary>Using Java</summary>

```java
WebAuthProvider.login(account)
    .withScheme("https")
    .withAuthTab()
    .start(this, callback);
```
</details>

For this to work:

- Add `https://{YOUR_DOMAIN}/android/{YOUR_APP_PACKAGE_NAME}/callback` to the **Allowed Callback URLs** (and **Allowed Logout URLs** for logout) of your application in the Auth0 Dashboard.
- Configure the app package name and SHA-256 certificate fingerprint under **Advanced Settings > Device Settings** so that Auth0 serves a matching `/.well-known/assetlinks.json`.

If the browser can't verify the domain, the login or logout fails with an `AuthenticationException` whose code is `a0.auth_tab_verification_failed`.

### Limitations with `CustomTabsOptions`

When `withAuthTab()` is combined with `withCustomTabsOptions()`, only a subset of options take effect. Auth Tab uses a separate intent builder (`AuthTabIntent`) and is always presented full-screen.

| Option | Supported |
|---|---|
| `withToolbarColor()` | ✅ Applied to the Auth Tab toolbar |
| `showTitle()` | ❌ Ignored — Auth Tab has no title-visibility option |
| `withEphemeralBrowsing()` | ✅ Honored — the Auth Tab runs in an isolated ephemeral session when the browser supports it (requires Chrome 136+ or a compatible browser); otherwise a warning is logged and it falls back to a regular Auth Tab |
| `withInitialHeight()` / `withInitialWidth()` | ❌ Ignored — Auth Tab is always full-screen |
| `withToolbarCornerRadius()` | ❌ Ignored |
| `withSideSheetBreakpoint()` | ❌ Ignored |
| `withBackgroundInteractionEnabled()` | ❌ Ignored |
