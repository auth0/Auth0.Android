## My Account API

Use the Auth0 My Account API to manage the current user's account.

To call the My Account API, you need an access token issued specifically for this API, including any required scopes for the operations you want to perform. See [API credentials](credentials-manager.md#api-credentials) to learn how to obtain one.

```kotlin
val client = MyAccountAPIClient(auth0, accessToken)
```

#### Using DPoP

If your application uses [DPoP (Demonstrating Proof of Possession)](https://auth0.com/docs/get-started/authentication-and-authorization-flow/call-your-api-using-the-authorization-code-flow-with-dpop), you can enable it on the My Account API client:

```kotlin
val client = MyAccountAPIClient(auth0, accessToken).useDPoP(context)
```

When DPoP is enabled, the client will automatically:
- Use the `DPoP` authorization scheme instead of `Bearer`
- Include a DPoP proof header on every request

<details>
    <summary>Using Java</summary>

```java
MyAccountAPIClient client = new MyAccountAPIClient(auth0, accessToken).useDPoP(context);
```
</details>

### Enroll a new passkey

**Scopes required:** `create:me:authentication_methods`

Enrolling a new passkey is a three-step process. First, you request an enrollment challenge from Auth0. Then you need to pass that challenge to Google's [Credential Manager](https://developer.android.com/identity/sign-in/credential-manager)
APIs to create a new passkey credential. Finally, you use the created passkey credential and the original challenge to enroll the passkey with Auth0.

#### Prerequisites

- A custom domain configured for your Auth0 tenant.
- The **Passkeys** grant to be enabled for your Auth0 application.
- The Android **Device Settings** configured for your Auth0 application.
- Passkeys are supported only on devices that run Android 9 (API level 28) or higher.

Check [our documentation](https://auth0.com/docs/native-passkeys-for-mobile-applications#before-you-begin) for more information.

#### 1. Request an enrollment challenge

You can specify an optional user identity identifier and/or a database connection name to help Auth0 find the user. The user identity identifier will be needed if the user logged in with a [linked account](https://auth0.com/docs/manage-users/user-accounts/user-account-linking).

```kotlin

val client = MyAccountAPIClient(account, accessToken)
 
client.passkeyEnrollmentChallenge()
    .start(object: Callback<PasskeyEnrollmentChallenge, MyAccountException> {
        override fun onSuccess(result: PasskeyEnrollmentChallenge) {
            print("Challenge: ${result.challenge}")
        }
        override fun onFailure(error: MyAccountException) {
            print("Error: ${error.message}")
        }
    })
```
<details>
    <summary>Using coroutines</summary>
    
```kotlin

    val client = MyAccountAPIClient(account, "accessToken")
     
    try {
        val challenge = client.passkeyEnrollmentChallenge()
            .await()
        println("Challenge: $challenge")
    } catch (exception: MyAccountException) {
        print("Error: ${exception.message}")
    }
```
</details>

<details>
    <summary>Using Java</summary>

```java

MyAccountAPIClient client = new MyAccountAPIClient(account, "accessToken");

client.passkeyEnrollmentChallenge()
        .start(new Callback<PasskeyEnrollmentChallenge, MyAccountException>() {
            @Override
            public void onSuccess(PasskeyEnrollmentChallenge result) {
                System.out.println(result);
            }
        
            @Override
            public void onFailure(@NonNull MyAccountException error) {
                System.out.println(error);
            }
});

```
</details>

#### 2. Create a new passkey credential

Use the enrollment challenge with the Google's [CredentialManager](https://developer.android.com/identity/sign-in/credential-manager) APIs to create a new passkey credential.

```kotlin
// Using coroutines
val request = CreatePublicKeyCredentialRequest(
    Gson().toJson(enrollmentChallenge.authParamsPublicKey)
)

val result = credentialManager.createCredential(requireContext(), request)

val passkeyCredentials = Gson().fromJson(
    (result as CreatePublicKeyCredentialResponse).registrationResponseJson,
    PublicKeyCredentials::class.java
)
```
<details>
    <summary>Using Java</summary>

```java

 CreateCredentialRequest request =
                new CreatePublicKeyCredentialRequest(new Gson().toJson(enrollmentChallenge.authParamsPublicKey()));
        credentialManager.createCredentialAsync(getContext(),
                request,
                cancellationSignal,
                <executor>,
                new CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException>() {
                    @Override
                    public void onResult(CreateCredentialResponse createCredentialResponse) {
                        PublicKeyCredentials credentials = new Gson().fromJson(
                                ((CreatePublicKeyCredentialResponse) createCredentialResponse).getRegistrationResponseJson(),
                                PublicKeyCredentials.class);
                    }
                    @Override
                    public void onError(@NonNull CreateCredentialException e) {}
                });

```
</details>


#### 3. Enroll the passkey

Use the created passkey credential and the enrollment challenge to enroll the passkey with Auth0.

```Kotlin

client.enroll(passkeyCredential,challenge)
    .start(object: Callback<PasskeyAuthenticationMethod, MyAccountException> {
        override fun onSuccess(result: PasskeyAuthenticationMethod) {
            println("Passkey enrolled successfully: ${result.id}")
        }
        
        override fun onFailure(error: MyAccountException) {
            println("Error enrolling passkey: ${error.message}")
        }
    })
```
<details>
    <summary>Using coroutines</summary>
    
```kotlin

try {
   val result = client.enroll(passkeyCredential, challenge)
       .await()
    println("Passkey enrolled successfully: ${result.id}")
} catch(error: MyAccountException) {
    println("Error enrolling passkey: ${error.message}")
}
```
</details>

<details>
    <summary>Using Java</summary>

```java

client.enroll(passkeyCredential, challenge)
        .start(new Callback<PasskeyAuthenticationMethod, MyAccountException>() {
            @Override
            public void onSuccess(@NonNull PasskeyAuthenticationMethod result) {
                System.out.println("Passkey enrolled successfully: " + result.getId());
            }

            @Override
            public void onFailure(@NonNull MyAccountException error) {
                System.out.println("Error enrolling passkey: " + error.getMessage());
            }
        });

```
</details>

### Get Available Factors
**Scopes required:** `read:me:factors`

Retrieves the list of multi-factor authentication (MFA) factors that are enabled for the tenant and available for the user to enroll.

**Prerequisites:**

Enable the desired MFA factors you want to be listed. Go to Auth0 Dashboard > Security > Multi-factor Auth.

```kotlin
myAccountClient.getFactors()
    .start(object : Callback<List<Factor>, MyAccountException> {
        override fun onSuccess(result: Factors) {
            // List of available factors in result.factors
        }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using Java</summary>

```java
myAccountClient.getFactors()
    .start(new Callback<List<Factor>, MyAccountException>() {
        @Override
        public void onSuccess(Factors result) {
            // List of available factors in result.getFactors()
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

### Get All Enrolled Authentication Methods
**Scopes required:** `read:me:authentication_methods`

Retrieves a detailed list of all the authentication methods that the current user has already enrolled in. You can optionally filter the results by type using `AuthenticationMethodType`.


**Prerequisites:**

The user must have one or more authentication methods already enrolled.

```kotlin
// Get all authentication methods
myAccountClient.getAuthenticationMethods()
    .start(object : Callback<List<AuthenticationMethod>, MyAccountException> {
        override fun onSuccess(result: List<AuthenticationMethod>) {
            // List of enrolled methods
        }
        override fun onFailure(error: MyAccountException) { }
    })

// Get authentication methods filtered by type
myAccountClient.getAuthenticationMethods(AuthenticationMethodType.PASSKEY)
    .start(object : Callback<List<AuthenticationMethod>, MyAccountException> {
        override fun onSuccess(result: List<AuthenticationMethod>) {
            // List of enrolled passkey methods only
        }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using Java</summary>

```java
// Get all authentication methods
myAccountClient.getAuthenticationMethods()
    .start(new Callback<List<AuthenticationMethod>, MyAccountException>() {
        @Override
        public void onSuccess(List<AuthenticationMethod> result) {
            // List of enrolled methods
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });

// Get authentication methods filtered by type
myAccountClient.getAuthenticationMethods(AuthenticationMethodType.PASSKEY)
    .start(new Callback<List<AuthenticationMethod>, MyAccountException>() {
        @Override
        public void onSuccess(List<AuthenticationMethod> result) {
            // List of enrolled passkey methods only
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

### Get a Single Authentication Method by ID
**Scopes required:** `read:me:authentication_methods`

Retrieves a single authentication method by its unique ID.

**Prerequisites:**

The user must have the specific authentication method (identified by its ID) already enrolled.

```kotlin
myAccountClient.getAuthenticationMethodById("phone|dev_...")
    .start(object : Callback<AuthenticationMethod, MyAccountException> {
        override fun onSuccess(result: AuthenticationMethod) {
            // The requested authentication method
        }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using Java</summary>

```java
myAccountClient.getAuthenticationMethodById("phone|dev_...")
    .start(new Callback<AuthenticationMethod, MyAccountException>() {
        @Override
        public void onSuccess(AuthenticationMethod result) {
            // The requested authentication method
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

### Enroll a Phone Method
**Scopes required:** `create:me:authentication_methods`

Enrolling a new phone authentication method is a two-step process. First, you request an enrollment challenge which sends an OTP to the user. Then, you must verify the enrollment with the received OTP.

**Prerequisites:**

Enable the MFA grant type for your application. Go to Auth0 Dashboard > Applications > Your App > Advanced Settings > Grant Types and select MFA.

Enable the Phone Message factor. Go to Auth0 Dashboard > Security > Multi-factor Auth > Phone Message.

```kotlin
myAccountClient.enrollPhone("+11234567890", PhoneAuthenticationMethodType.SMS)
    .start(object : Callback<EnrollmentChallenge, MyAccountException> {
        override fun onSuccess(result: EnrollmentChallenge) {
            // OTP sent. Use result.id and result.authSession to verify.
        }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using Java</summary>

```java
myAccountClient.enrollPhone("+11234567890", PhoneAuthenticationMethodType.SMS)
    .start(new Callback<EnrollmentChallenge, MyAccountException>() {
        @Override
        public void onSuccess(EnrollmentChallenge result) {
            // OTP sent. Use result.getId() and result.getAuthSession() to verify.
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```

</details>

### Enroll an Email Method
**Scopes required:** `create:me:authentication_methods`

Enrolling a new email authentication method is a two-step process. First, you request an enrollment challenge which sends an OTP to the user. Then, you must verify the enrollment with the received OTP.

**Prerequisites:**

Enable the MFA grant type for your application. Go to Auth0 Dashboard > Applications > Your App > Advanced Settings > Grant Types and select MFA.

Enable the Email factor. Go to Auth0 Dashboard > Security > Multi-factor Auth > Email.

```kotlin
myAccountClient.enrollEmail("user@example.com")
    .start(object : Callback<EnrollmentChallenge, MyAccountException> {
        override fun onSuccess(result: EnrollmentChallenge) {
            // OTP sent. Use result.id and result.authSession to verify.
        }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using Java</summary>

```java
myAccountClient.enrollEmail("user@example.com")
    .start(new Callback<EnrollmentChallenge, MyAccountException>() {
        @Override
        public void onSuccess(EnrollmentChallenge result) {
            // OTP sent. Use result.getId() and result.getAuthSession() to verify.
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

### Enroll a TOTP (Authenticator App) Method

**Scopes required:** `create:me:authentication_methods`

Enrolling a new TOTP (Authenticator App) authentication method is a two-step process. First, you request an enrollment challenge which provides a QR code or manual entry key. Then, you must verify the enrollment with an OTP from the authenticator app.

**Prerequisites:**

Enable the MFA grant type for your application. Go to Auth0 Dashboard > Applications > Your App > Advanced Settings > Grant Types and select MFA.

Enable the One-time Password factor. Go to Auth0 Dashboard > Security > Multi-factor Auth > One-time Password.

```kotlin
myAccountClient.enrollTotp()
    .start(object : Callback<TotpEnrollmentChallenge, MyAccountException> {
        override fun onSuccess(result: TotpEnrollmentChallenge) {
            // The result is already a TotpEnrollmentChallenge, no cast is needed.
            // Show QR code from result.barcodeUri or manual code from result.manualInputCode
            // Then use result.id and result.authSession to verify.
        }
        override fun onFailure(error: MyAccountException) { }
    })
```

<details>
    <summary>Using Java</summary>

```java
myAccountClient.enrollTotp()
    .start(new Callback<TotpEnrollmentChallenge, MyAccountException>() {
        @Override
        public void onSuccess(TotpEnrollmentChallenge result) {
            // The result is already a TotpEnrollmentChallenge, no cast is needed.
            // Show QR code from result.getBarcodeUri() or manual code from result.getManualInputCode()
            // Then use result.getId() and result.getAuthSession() to verify.
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

### Enroll a Push Notification Method
**Scopes required:** `create:me:authentication_methods`

Enrolling a new Push Notification authentication method is a two-step process. First, you request an enrollment challenge which provides a QR code. Then, after the user scans the QR code and approves, you must confirm the enrollment.

**Prerequisites:**

Enable the MFA grant type for your application. Go to Auth0 Dashboard > Applications > Your App > Advanced Settings > Grant Types and select MFA.

Enable the Push Notification factor. Go to Auth0 Dashboard > Security > Multi-factor Auth > Push Notification using Auth0 Guardian.

```kotlin
myAccountClient.enrollPushNotification()
    .start(object : Callback<TotpEnrollmentChallenge, MyAccountException> {
        override fun onSuccess(result: TotpEnrollmentChallenge) {
            // The result is already a TotpEnrollmentChallenge, no cast is needed.
            // Show QR code from result.barcodeUri to be scanned by Auth0 Guardian/Verify
            // Then use result.id and result.authSession to verify.
        }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using Java</summary>

```java
myAccountClient.enrollPushNotification()
    .start(new Callback<TotpEnrollmentChallenge, MyAccountException>() {
    @Override
    public void onSuccess(TotpEnrollmentChallenge result) {
        // The result is already a TotpEnrollmentChallenge, no cast is needed.
        // Show QR code from result.getBarcodeUri() to be scanned by Auth0 Guardian/Verify
        // Then use result.getId() and result.getAuthSession() to verify.
    }
    @Override
    public void onFailure(@NonNull MyAccountException error) { }
});
```
</details>

### Enroll a Recovery Code
**Scopes required:** `create:me:authentication_methods`

Enrolls a new recovery code for the user. This is a single-step process that immediately returns the recovery code. The user must save this code securely as it will not be shown again.

**Prerequisites:**

Enable the MFA grant type for your application. Go to Auth0 Dashboard > Applications > Your App > Advanced Settings > Grant Types and select MFA.

Enable the Recovery Code factor. Go to Auth0 Dashboard > Security > Multi-factor Auth > Recovery Code.

```kotlin
myAccountClient.enrollRecoveryCode()
    .start(object : Callback<RecoveryCodeEnrollmentChallenge, MyAccountException> {
        override fun onSuccess(result: RecoveryCodeEnrollmentChallenge) {
            // The result is already a RecoveryCodeEnrollmentChallenge, no cast is needed.
            // Display and require the user to save result.recoveryCode
            // This method is already verified.
        }
        override fun onFailure(error: MyAccountException) { }
    })

```
<details>
    <summary>Using Java</summary>

```java
myAccountClient.enrollRecoveryCode()
    .start(new Callback<RecoveryCodeEnrollmentChallenge, MyAccountException>() {
    @Override
    public void onSuccess(RecoveryCodeEnrollmentChallenge result) {
        // The result is already a RecoveryCodeEnrollmentChallenge, no cast is needed.
        // Display and require the user to save result.getRecoveryCode()
        // This method is already verified.
    }
    @Override
    public void onFailure(@NonNull MyAccountException error) { }
});
```
</details>

### Enroll a Password Method
**Scopes required:** `create:me:authentication_methods`

Enrolling a password authentication method is a two-step process. First, you request an enrollment challenge, which returns the connection's password [policy](https://auth0.com/docs/authenticate/database-connections/password-options) so you can guide the user to choose a compliant password. Then, you confirm the enrollment with the new password.

#### 1. Request an enrollment challenge

```kotlin
myAccountClient.enrollPassword()
    .start(object : Callback<PasswordEnrollmentChallenge, MyAccountException> {
        override fun onSuccess(result: PasswordEnrollmentChallenge) {
            // Use result.policy to validate the user's new password before confirming.
            // Then use result.id and result.authSession to verify.
        }
        override fun onFailure(error: MyAccountException) { }
    })
```

<details>
    <summary>Using Java</summary>

```java
myAccountClient.enrollPassword()
    .start(new Callback<PasswordEnrollmentChallenge, MyAccountException>() {
        @Override
        public void onSuccess(PasswordEnrollmentChallenge result) {
            // Use result.getPolicy() to validate the user's new password before confirming.
            // Then use result.getId() and result.getAuthSession() to verify.
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

#### 2. Confirm the enrollment

```kotlin
myAccountClient.verifyPassword("challenge_id_from_enroll", "auth_session_from_enroll", "new_password")
    .start(object : Callback<PasswordAuthenticationMethod, MyAccountException> {
        override fun onSuccess(result: PasswordAuthenticationMethod) {
            // Enrollment successful
        }
        override fun onFailure(error: MyAccountException) { }
    })
```

<details>
    <summary>Using Java</summary>

```java
myAccountClient.verifyPassword("challenge_id_from_enroll", "auth_session_from_enroll", "new_password")
    .start(new Callback<PasswordAuthenticationMethod, MyAccountException>() {
        @Override
        public void onSuccess(PasswordAuthenticationMethod result) {
            // Enrollment successful
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

### Verify an Enrollment
**Scopes required:** `create:me:authentication_methods`

Confirms the enrollment of an authentication method after the user has completed the initial challenge (e.g., entered an OTP, scanned a QR code).

Prerequisites:

An enrollment must have been successfully started to obtain the challenge_id and auth_session.

```kotlin
// For OTP-based factors (TOTP, Email, Phone)
myAccountClient.verifyOtp("challenge_id_from_enroll", "123456", "auth_session_from_enroll")
    .start(object : Callback<AuthenticationMethod, MyAccountException> {
        override fun onSuccess(result: AuthenticationMethod) {
            // Enrollment successful
        }
        override fun onFailure(error: MyAccountException) { }
    })

// For Push Notification factor
myAccountClient.verify("challenge_id_from_enroll", "auth_session_from_enroll")
    .start(object : Callback<AuthenticationMethod, MyAccountException> {
        override fun onSuccess(result: AuthenticationMethod) {
            // Enrollment successful
        }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using Java</summary>

```java
// For OTP-based factors (TOTP, Email, Phone)
myAccountClient.verifyOtp("challenge_id_from_enroll", "123456", "auth_session_from_enroll")
    .start(new Callback<AuthenticationMethod, MyAccountException>() {
        @Override
        public void onSuccess(AuthenticationMethod result) {
            // Enrollment successful
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });

// For Push Notification factor
myAccountClient.verify("challenge_id_from_enroll", "auth_session_from_enroll")
    .start(new Callback<AuthenticationMethod, MyAccountException>() {
        @Override
        public void onSuccess(AuthenticationMethod result) {
            // Enrollment successful
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

### Delete an Authentication Method
**Scopes required:** `delete:me:authentication_methods`

Deletes an existing authentication method belonging to the current user.

**Prerequisites:**

The user must have the specific authentication method (identified by its ID) already enrolled.

```kotlin
myAccountClient.deleteAuthenticationMethod("phone|dev_...")
    .start(object : Callback<Unit, MyAccountException> {
        override fun onSuccess(result: Unit) {
            // Deletion successful
        }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using Java</summary>

```java
myAccountClient.deleteAuthenticationMethod("phone|dev_...")
    .start(new Callback<Void, MyAccountException>() {
        @Override
        public void onSuccess(Void result) {
            // Deletion successful
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>



### Update an Authentication Method
**Scopes required:** `update:me:authentication_methods`

Updates a single authentication method.

**Prerequisites:**

The user must have the specific authentication method (identified by its ID) already enrolled.

```kotlin
myAccountClient.updateAuthenticationMethodById("{Authentication_Id}", "{Name}")
    .start(object : Callback<Unit, MyAccountException> {
        override fun onSuccess(result: Unit) {
            // Deletion successful
        }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using Java</summary>

```java
myAccountClient.updateAuthenticationMethodById("{Authentication_Id}", "{Name}")
    .start(new Callback<Void, MyAccountException>() {
        @Override
        public void onSuccess(Void result) {
            // Deletion successful
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

### Get the User Profile [Beta]
**Scopes required:** `read:me:profile`

Retrieves the current user's profile. Each entry in `profilePolicy` describes whether the user can edit a field (`access`), where its value comes from (`source`), and why it is read-only (`reason`), so you can render an editable or read-only UI without checking the connection type. Entries are keyed by a JSON Pointer to the field, e.g. `/given_name`. `GetUserProfileOptions` and `UpdateUserProfileRequest` are in the `com.auth0.android.myaccount.request` package.

> [!NOTE]
> The My Account profile API is currently in [Beta](https://auth0.com/docs/troubleshoot/product-lifecycle/product-release-stages#beta). It might change before General Availability, and Auth0 does not support beta functionality for production use. The feature must be enabled for your tenant.

**Prerequisites:**

- The profile feature must be enabled for your tenant. Until it is, requests fail with a `MyAccountException` with status code `403`: usually `A0E-403-0002` (Insufficient Scope), because the profile scopes can't be granted, or `A0E-403-0003` (Not Entitled) for a token issued before the feature was disabled.
- Grant the `read:me:profile` scope to your application under Auth0 Dashboard > Applications > APIs > Auth0 My Account API > Application Access.

```kotlin
myAccountClient.getUserProfile()
    .start(object : Callback<MyAccountProfile, MyAccountException> {
        override fun onSuccess(result: MyAccountProfile) {
            val canEditGivenName =
                result.profilePolicy["/given_name"]?.access == ProfileFieldAccess.READ_WRITE
        }
        override fun onFailure(error: MyAccountException) {
            print("Error: ${error.message}")
        }
    })

// Only return the listed fields. profilePolicy is empty unless "profile_policy" is listed.
myAccountClient.getUserProfile(GetUserProfileOptions(fields = listOf("given_name", "picture", "profile_policy")))
    .start(callback)

// Return every field except the listed ones. profilePolicy is empty if it is listed.
myAccountClient.getUserProfile(GetUserProfileOptions(fields = listOf("profile_policy"), includeFields = false))
    .start(callback)
```
<details>
    <summary>Using coroutines</summary>

```kotlin
try {
    val profile = myAccountClient.getUserProfile().await()
    val givenName = profile.givenName
} catch (exception: MyAccountException) {
    print("Error: ${exception.message}")
}
```
</details>
<details>
    <summary>Using Java</summary>

```java
myAccountClient.getUserProfile()
    .start(new Callback<MyAccountProfile, MyAccountException>() {
        @Override
        public void onSuccess(MyAccountProfile result) {
            // The user's profile
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });

// Only return some fields
GetUserProfileOptions options = new GetUserProfileOptions(Arrays.asList("given_name", "picture"));
myAccountClient.getUserProfile(options).start(callback);
```
</details>

### Update the User Profile [Beta]
**Scopes required:** `update:me:profile`

Updates the user's editable profile fields, and returns the full updated profile.

> [!NOTE]
> The My Account profile API is currently in [Beta](https://auth0.com/docs/troubleshoot/product-lifecycle/product-release-stages#beta). It might change before General Availability, and Auth0 does not support beta functionality for production use. The feature must be enabled for your tenant.

- Properties left as `null` in `UpdateUserProfileRequest` are not sent and remain unchanged.
- An empty `UpdateUserProfileRequest()` is valid and returns the current profile.
- If a field can't be updated (for example, it is managed by the identity provider), the request fails with status code `400`, and `MyAccountException.validationErrors` describes each rejected field: `pointer` (e.g. `/given_name`), `detail`, and `source`.

**Prerequisites:**

The same as [Get the User Profile](#get-the-user-profile-beta), with the `update:me:profile` scope.

```kotlin
val request = UpdateUserProfileRequest(givenName = "Jane", nickname = "jane")
myAccountClient.updateUserProfile(request)
    .start(object : Callback<MyAccountProfile, MyAccountException> {
        override fun onSuccess(result: MyAccountProfile) {
            // The updated profile
        }
        override fun onFailure(error: MyAccountException) {
            error.validationErrors?.forEach {
                Log.e("MyApp", "${it.pointer}: ${it.detail} (${it.source})")
            }
        }
    })
```
<details>
    <summary>Using coroutines</summary>

```kotlin
try {
    val updated = myAccountClient.updateUserProfile(UpdateUserProfileRequest(givenName = "Jane"))
        .await()
    val givenName = updated.givenName
} catch (exception: MyAccountException) {
    print("Error: ${exception.message}")
}
```
</details>
<details>
    <summary>Using Java</summary>

```java
UpdateUserProfileRequest request = new UpdateUserProfileRequest("Jane");
myAccountClient.updateUserProfile(request)
    .start(new Callback<MyAccountProfile, MyAccountException>() {
        @Override
        public void onSuccess(MyAccountProfile result) {
            // The updated profile
        }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

### Consents [Limited EA]

Let the user approve or deny consent requests on their device (for example, a CIBA or push-notification request from another channel), and sign approvals with a device-bound key so the decision can't be repudiated later.

> [!NOTE]
> Consents and consent signing keys are currently in Limited Early Access. To request access to this feature, contact your Auth0 representative.

> [!IMPORTANT]
> Always show the consent to the user, including its `authorizationDetails`, before you approve it. The SDK can't check that the user saw what they are approving.

How it works:

1. Generate a `ConsentSigningKey` in the Android Keystore and register its public key with Auth0. Do this once per protection factor; a user can have up to 8 registered keys.
2. Fetch the consent with `getConsent()` or `getConsents()`.
3. Approve a **rich consent** (one with a non-empty `authorization_details`) with `approveConsent(consent, key, activity)`. The SDK signs the consent's `authorization_details`, `consent_id` and `created_at` with ES256, prompting for biometrics or the device credential if the key requires it, and sends the signature to Auth0.
4. Approve consents **without** `authorization_details` (missing or `[]`) with the unsigned `approveConsent(consent)`. They must not be signed.

Consent types are in `com.auth0.android.result`; key types are in `com.auth0.android.myaccount.consent`.

Key setup (generate and register) is an explicit, one-time step. It needs your decisions (the protection, the device name shown to the user, when to ask for biometrics) and counts against the 8-key limit, so `approveConsent` never does it for you.

Which `approveConsent` to use:

| Overload | When to use | Needs an activity? |
|---|---|---|
| `approveConsent(consent, key, activity, ...)` | The normal path. The SDK's Keystore key signs, and the SDK shows the biometric or device-credential prompt | Yes, for `BIOMETRIC` and `DEVICE_CREDENTIAL` keys. The activity is only used for the prompt of that call |
| `approveConsent(consent, signer, ...)` | Your app signs with its own key store, e.g. an app-bound PIN, which Android Keystore can't enforce | No |
| `approveConsent(consent, ...)` | Unsigned. Required for consents without `authorization_details` | No |

**Prerequisites:**

| Setting | Who | Where |
|---|---|---|
| The consents feature (`my_account_consents`) enabled for your tenant | Auth0 | Tenant (Limited Early Access) |
| The My Account API activated, with a client grant for your app covering `read:me:consents`, `create:me:consents`, `create:me:consent_signing_keys`, `read:me:consent_signing_keys`, `delete:me:consent_signing_keys` | Tenant admin | Auth0 Dashboard > Applications > APIs > Auth0 My Account API > Application Access |
| `my-account` in the application's `async_approval_notification_channels` | Tenant admin | Management API (application settings) |
| Optional: `require_consent_non_repudiation` on the API, so Auth0 rejects unsigned approvals | Tenant admin | Management API (resource server) |
| `Auth0.getInstance(context, ...)` (an overload that takes a `Context`) called once at app start, e.g. in `Application.onCreate` | App developer | App code. Without it, the key APIs fail with `ConsentSigningException.SDK_NOT_INITIALIZED` |
| A real device for hardware-backed keys (emulators usually have none) | App developer | — |

No manifest or Gradle changes are needed: the SDK already includes `androidx.biometric`.

Biometric or device-credential keys need a `FragmentActivity` to show the prompt, and work with `start()` or `await()` only. `execute()` fails with `ConsentSigningException.PROMPT_REQUIRES_ASYNC`.

#### Create and register a consent signing key
**Scopes required:** `create:me:consent_signing_keys`

Create the `Auth0` instance with `Auth0.getInstance(context, ...)` at app start first: the key APIs use the application context it stores.

`ConsentSigningKey.generate()` creates a P-256 key in StrongBox or the TEE. It throws `ConsentSigningException`, e.g. `HARDWARE_UNAVAILABLE` on devices without a hardware-backed Keystore, `PROTECTION_UNSUPPORTED` for `DEVICE_CREDENTIAL` below API 30, or `BIOMETRIC_UNAVAILABLE` when the device can't authenticate the user for that protection (no fingerprint or face enrolled for `BIOMETRIC`, no screen lock for `DEVICE_CREDENTIAL`). Pass `allowSoftwareKey = true` to accept a software key on emulators; it is ignored unless your app is debuggable.

Choose the protection with care. `BIOMETRIC` and `DEVICE_CREDENTIAL` keys only sign after the user authenticates, so the signature shows the user approved. A `NONE` key signs without the user: the signature proves which device signed, not that the user approved, and any code running in your app process, including third-party libraries, can use it. On API 28+ a `NONE` key can't sign while the device is locked (this fails with `SIGNING_FAILED`).

On success, the SDK stores the returned `kid` with the key, so `ConsentSigningKey.load()` returns a registered key in later sessions. Keys survive logout.

`generate`, `load` and `delete` do Keystore work, and generating a StrongBox key can take a second or more, so call them off the main thread. Register a key once: while a registration is still running, another `registerConsentSigningKey` for the same key fails with `REGISTRATION_IN_PROGRESS` instead of creating a second key.

```kotlin
// On a background thread
val key = ConsentSigningKey.load("biometric")
    ?: ConsentSigningKey.generate("biometric", ConsentSigningProtection.BIOMETRIC)

if (key.kid == null) {
    myAccountClient.registerConsentSigningKey(key, deviceIdentifier = "Pixel 9")
        .start(object : Callback<RegisteredConsentSigningKey, MyAccountException> {
            override fun onSuccess(result: RegisteredConsentSigningKey) {
                // key.kid == result.kid
            }
            override fun onFailure(error: MyAccountException) {
                // 422: the user already has the maximum number of keys
            }
        })
}
```
<details>
    <summary>Using coroutines</summary>

```kotlin
try {
    val key = withContext(Dispatchers.IO) {
        ConsentSigningKey.load("biometric")
            ?: ConsentSigningKey.generate("biometric", ConsentSigningProtection.BIOMETRIC)
    }
    if (key.kid == null) {
        myAccountClient.registerConsentSigningKey(key, "Pixel 9").await()
    }
} catch (exception: ConsentSigningException) {
    // Key generation failed, e.g. HARDWARE_UNAVAILABLE
} catch (exception: MyAccountException) {
    print("Error: ${exception.message}")
}
```
</details>
<details>
    <summary>Using Java</summary>

```java
// On a background thread
ConsentSigningKey key = ConsentSigningKey.load("biometric");
if (key == null) {
    key = ConsentSigningKey.generate("biometric", ConsentSigningProtection.BIOMETRIC);
}
if (key.getKid() == null) {
    myAccountClient.registerConsentSigningKey(key, "Pixel 9")
        .start(new Callback<RegisteredConsentSigningKey, MyAccountException>() {
            @Override
            public void onSuccess(RegisteredConsentSigningKey result) { }
            @Override
            public void onFailure(@NonNull MyAccountException error) { }
        });
}
```
</details>

#### Recover from key errors

Keys survive logout: a key identifies the device, not the session, and it's registered with Auth0. When both the stored user and the current access token have a `sub`, the SDK refuses to sign for another user (`KEY_BELONGS_TO_ANOTHER_USER`); with an opaque token it can't check. To remove keys on logout, for example on shared devices, call `deleteConsentSigningKey(kid)`.

The SDK keeps each key's metadata (its protection, its `kid` and a SHA-256 hash of the registering user's `sub`) in the app's private `SharedPreferences` file `com.auth0.consent_signing_keys`. It isn't cleared on logout. Keystore keys never leave the device, so a restored copy of this file is of no use on another device; exclude it from Android backup in your app's backup rules:

```xml
<!-- res/xml/backup_rules.xml (android:fullBackupContent, API 30 and below) -->
<full-backup-content>
    <exclude domain="sharedpref" path="com.auth0.consent_signing_keys.xml" />
</full-backup-content>

<!-- res/xml/data_extraction_rules.xml (android:dataExtractionRules, API 31+) -->
<data-extraction-rules>
    <cloud-backup>
        <exclude domain="sharedpref" path="com.auth0.consent_signing_keys.xml" />
    </cloud-backup>
    <device-transfer>
        <exclude domain="sharedpref" path="com.auth0.consent_signing_keys.xml" />
    </device-transfer>
</data-extraction-rules>
```

| Situation | Error | What to do |
|---|---|---|
| `generate` for a label that already has a key | `KEY_ALREADY_EXISTS` | Use `load(label)`, or `delete(label)` first to replace it |
| `register` for a key that already has a `kid` | `KEY_ALREADY_REGISTERED` | Nothing: it's registered |
| `register` while another registration of the same key is running | `REGISTRATION_IN_PROGRESS` | Wait for the first call's result; don't register again |
| `register` fails (network, 400, 401/403, 429) | `MyAccountException` | The key stays unregistered (`kid == null`), which is safe. Retry `register` with the same key |
| `register` fails with 422 | `MyAccountException` (422) | The user has 8 keys. List them with `getConsentSigningKeys()`, delete an unused one with `deleteConsentSigningKey(kid)`, then retry |
| `register` timed out, but Auth0 may have created the key | `MyAccountException` (network) | Retry with the same key. An extra key left by the timed-out attempt does no harm beyond counting towards the 8-key limit. It can't be told apart from other keys (`deviceIdentifier` is only a label), so don't delete keys automatically: show the user `getConsentSigningKeys()` and let them remove ones they don't recognise |
| A new biometric was enrolled | `KEY_INVALIDATED` | `key.kid?.let { myAccountClient.deleteConsentSigningKey(it).await() }`, and once that succeeds, `generate` and `register` a new key |
| Key API used before the SDK stored a context | `SDK_NOT_INITIALIZED` | Call `Auth0.getInstance(context, ...)` at app start |
| Approve with a key that has no `kid` | `KEY_NOT_REGISTERED` | Register the key first |
| Key registered for another user | `KEY_BELONGS_TO_ANOTHER_USER` | Generate and register a new key, with a different label, for this user |

#### Get consents
**Scopes required:** `read:me:consents`

```kotlin
myAccountClient.getConsent(consentId)
    .start(object : Callback<Consent, MyAccountException> {
        override fun onSuccess(result: Consent) {
            // Show result.requestedDetails (bindingMessage, scope, authorizationDetails) to the user
        }
        override fun onFailure(error: MyAccountException) { }
    })

myAccountClient.getConsents()
    .start(object : Callback<List<Consent>, MyAccountException> {
        override fun onSuccess(result: List<Consent>) { }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using coroutines</summary>

```kotlin
try {
    val consent = myAccountClient.getConsent(consentId).await()
    val pending = myAccountClient.getConsents().await()
} catch (exception: MyAccountException) {
    print("Error: ${exception.message}")
}
```
</details>
<details>
    <summary>Using Java</summary>

```java
myAccountClient.getConsent(consentId)
    .start(new Callback<Consent, MyAccountException>() {
        @Override
        public void onSuccess(Consent result) { }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });

myAccountClient.getConsents()
    .start(new Callback<List<Consent>, MyAccountException>() {
        @Override
        public void onSuccess(List<Consent> result) { }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

#### Approve a consent with a signature
**Scopes required:** `create:me:consents`

Before asking the user to approve, show them what they're approving: the consent's `requestedDetails.authorizationDetails` (for example, the amount and payee) and its `bindingMessage`. The SDK can't check that the user saw it.

The binding message only lets the user match this device with the one that started the request. It's set by that client and isn't part of what gets signed (the signature covers `authorization_details`, the consent ID and its creation time), so a misbehaving client could show "Approve $5" while the signed details say $5,000. Always render `authorizationDetails` yourself; don't rely on the binding message, or on the prompt's default description, to describe them.

Pass the `Consent` exactly as the SDK returned it. For consents started by a push notification, also pass the `challengeResponse` that the Guardian SDK builds from `consent.challenge`. Use `ConsentPromptOptions` to customise the prompt text; if you don't set a description, the prompt shows the consent's binding message. Start the approval while the activity is in the foreground: if it's stopped (for example, when an approval is triggered from a notification), the request fails with `NO_ACTIVITY` instead of showing the prompt.

The SDK checks `expires_at` against the device clock before the prompt and again before sending, with 60 seconds of leeway for clock differences, and fails with `CONSENT_EXPIRED`. The server's clock decides: it answers `404` for a consent that has expired or no longer exists.

Local failures (no request is sent) are reported as a `MyAccountException` whose `consentSigningError` is set, e.g. `USER_CANCELLED`, `LOCKED_OUT`, `KEY_INVALIDATED` (a new biometric was enrolled: delete and re-create the key), `KEY_NOT_REGISTERED`, `KEY_BELONGS_TO_ANOTHER_USER`, `CONSENT_EXPIRED`, `PROMPT_IN_PROGRESS` (a prompt is already open, e.g. after a double tap), or `NOT_A_RICH_CONSENT` (use the unsigned approval below). The SDK doesn't retry a decision on its own; the only automatic retries are the transport-level ones that apply to every request (with DPoP, one retry with a fresh proof when the server asks for a nonce, and OkHttp's single retry of a `503` with `Retry-After: 0`). See [Handle errors](#handle-errors) for a full example.

```kotlin
myAccountClient.approveConsent(
    consent,
    key,
    activity,
    challengeResponse = null,
    promptOptions = ConsentPromptOptions(title = "Approve payment", subtitle = consent.requestedDetails.bindingMessage)
).start(object : Callback<ConsentDecision, MyAccountException> {
    override fun onSuccess(result: ConsentDecision) {
        // result.status == ConsentDecisionStatus.APPROVED (UNKNOWN if Auth0 returns a status this SDK doesn't know)
    }
    override fun onFailure(error: MyAccountException) {
        when (error.consentSigningError) {
            ConsentSigningException.USER_CANCELLED -> { /* the user dismissed the prompt */ }
            null -> { /* server or network error, see error.statusCode */ }
            else -> { /* other local error */ }
        }
    }
})
```
<details>
    <summary>Using coroutines</summary>

```kotlin
try {
    val decision = myAccountClient.approveConsent(consent, key, activity).await()
} catch (exception: MyAccountException) {
    if (exception.consentSigningError == ConsentSigningException.USER_CANCELLED) {
        // The user dismissed the prompt
    }
}
```
Cancelling the coroutine dismisses the prompt.
</details>
<details>
    <summary>Using Java</summary>

```java
myAccountClient.approveConsent(consent, key, activity, challengeResponse, new ConsentPromptOptions("Approve payment"))
    .start(new Callback<ConsentDecision, MyAccountException>() {
        @Override
        public void onSuccess(ConsentDecision result) { }
        @Override
        public void onFailure(@NonNull MyAccountException error) {
            if (ConsentSigningException.USER_CANCELLED.equals(error.getConsentSigningError())) {
                // The user dismissed the prompt
            }
        }
    });
```
</details>

If the activity is destroyed while the prompt is showing (for example, the screen rotates), the SDK dismisses the prompt and the request fails with `NO_ACTIVITY`. Nothing was signed and the consent stays pending, so start the approval again from the new activity.

Only one prompt can be open per activity. While the consent prompt is showing, a `SecureCredentialsManager` call that needs biometric authentication on the same activity fails with `CredentialsManagerException.BIOMETRIC_PROMPT_IN_PROGRESS` instead of taking over the consent prompt; retry it once the prompt closes.

#### Approve a consent without a signature
**Scopes required:** `create:me:consents`

Use this for consents without `authorization_details`. If the API requires non-repudiation, the server rejects unsigned approvals of rich consents.

```kotlin
myAccountClient.approveConsent(consent)
    .start(object : Callback<ConsentDecision, MyAccountException> {
        override fun onSuccess(result: ConsentDecision) { }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using coroutines</summary>

```kotlin
try {
    val decision = myAccountClient.approveConsent(consent, challengeResponse).await()
} catch (exception: MyAccountException) {
    print("Error: ${exception.message}")
}
```
</details>
<details>
    <summary>Using Java</summary>

```java
myAccountClient.approveConsent(consent)
    .start(new Callback<ConsentDecision, MyAccountException>() {
        @Override
        public void onSuccess(ConsentDecision result) { }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

#### Deny a consent
**Scopes required:** `create:me:consents`

Denying needs no key. Pass the Guardian `challengeResponse` for consents started by a push notification.

```kotlin
myAccountClient.denyConsent(consent.id)
    .start(object : Callback<ConsentDecision, MyAccountException> {
        override fun onSuccess(result: ConsentDecision) {
            // result.status == ConsentDecisionStatus.DENIED
        }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using coroutines</summary>

```kotlin
try {
    val decision = myAccountClient.denyConsent(consent.id, challengeResponse).await()
} catch (exception: MyAccountException) {
    print("Error: ${exception.message}")
}
```
</details>
<details>
    <summary>Using Java</summary>

```java
myAccountClient.denyConsent(consent.getId())
    .start(new Callback<ConsentDecision, MyAccountException>() {
        @Override
        public void onSuccess(ConsentDecision result) { }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

#### Sign with your own key
**Scopes required:** `create:me:consents`

If you manage the signing key yourself (for example, protected by an app PIN), implement `ConsentSigner`. Return the raw 64-byte `R || S` ES256 signature of `signingInput`, and use the `kid` Auth0 returned when you registered the public key. With `start()` and `await()`, `sign` is called on a background thread; call the callback exactly once, from any thread (the SDK ignores any later call). Switch to the main thread yourself to show UI.

```kotlin
val signer = object : ConsentSigner {
    override val kid = myRegisteredKid
    override fun sign(signingInput: ByteArray, callback: Callback<ByteArray, ConsentSigningException>) {
        callback.onSuccess(myKey.signP1363(signingInput))
    }
}

myAccountClient.approveConsent(consent, signer)
    .start(object : Callback<ConsentDecision, MyAccountException> {
        override fun onSuccess(result: ConsentDecision) { }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using coroutines</summary>

```kotlin
try {
    val decision = myAccountClient.approveConsent(consent, signer).await()
} catch (exception: MyAccountException) {
    print("Error: ${exception.message}")
}
```
</details>
<details>
    <summary>Using Java</summary>

```java
myAccountClient.approveConsent(consent, signer)
    .start(new Callback<ConsentDecision, MyAccountException>() {
        @Override
        public void onSuccess(ConsentDecision result) { }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

#### Manage consent signing keys
**Scopes required:** `read:me:consent_signing_keys`, `delete:me:consent_signing_keys`

`deleteConsentSigningKey(kid)` deletes the key from Auth0. Once the server confirms, if this device holds that key, the SDK also deletes it from the device; keys of other devices are only deleted from Auth0. If the request fails, nothing changes on the device. `ConsentSigningKey.delete(label)` only deletes the key from the device; it stays registered with Auth0.

```kotlin
myAccountClient.getConsentSigningKeys()
    .start(object : Callback<List<ConsentSigningKeyInfo>, MyAccountException> {
        override fun onSuccess(result: List<ConsentSigningKeyInfo>) { }
        override fun onFailure(error: MyAccountException) { }
    })

myAccountClient.getConsentSigningKey(kid)
    .start(object : Callback<ConsentSigningKeyInfo, MyAccountException> {
        override fun onSuccess(result: ConsentSigningKeyInfo) { }
        override fun onFailure(error: MyAccountException) { }
    })

myAccountClient.deleteConsentSigningKey(kid)
    .start(object : Callback<Void?, MyAccountException> {
        override fun onSuccess(result: Void?) { }
        override fun onFailure(error: MyAccountException) { }
    })
```
<details>
    <summary>Using coroutines</summary>

```kotlin
try {
    val keys = myAccountClient.getConsentSigningKeys().await()
    val info = myAccountClient.getConsentSigningKey(kid).await()
    myAccountClient.deleteConsentSigningKey(kid).await()
} catch (exception: MyAccountException) {
    print("Error: ${exception.message}")
}
```
</details>
<details>
    <summary>Using Java</summary>

```java
myAccountClient.getConsentSigningKeys()
    .start(new Callback<List<ConsentSigningKeyInfo>, MyAccountException>() {
        @Override
        public void onSuccess(List<ConsentSigningKeyInfo> result) { }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });

myAccountClient.getConsentSigningKey(kid)
    .start(new Callback<ConsentSigningKeyInfo, MyAccountException>() {
        @Override
        public void onSuccess(ConsentSigningKeyInfo result) { }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });

myAccountClient.deleteConsentSigningKey(kid)
    .start(new Callback<Void, MyAccountException>() {
        @Override
        public void onSuccess(Void result) { }
        @Override
        public void onFailure(@NonNull MyAccountException error) { }
    });
```
</details>

#### Handle errors

Check the local error first, then the HTTP status:

```kotlin
myAccountClient.approveConsent(consent, key, activity)
    .start(object : Callback<ConsentDecision, MyAccountException> {
        override fun onSuccess(result: ConsentDecision) { /* show success */ }

        override fun onFailure(error: MyAccountException) {
            val local = error.consentSigningError
            when {
                local == ConsentSigningException.USER_CANCELLED -> Unit                  // stay on the screen, no error
                local == ConsentSigningException.LOCKED_OUT -> showMessage("Too many attempts. Try again later.")
                local == ConsentSigningException.BIOMETRIC_UNAVAILABLE -> showMessage("Set up fingerprint or face unlock to approve.")
                local == ConsentSigningException.KEY_INVALIDATED -> reRegisterKey()      // see "Recover from key errors"
                local == ConsentSigningException.CONSENT_EXPIRED -> refreshConsents()
                local != null -> showMessage("Couldn't approve. Please try again.")
                error.statusCode == 404 -> refreshConsents()                            // expired or no longer exists
                error.statusCode == 409 -> refreshConsents()                            // already decided
                error.statusCode == 401 -> renewMyAccountToken()
                error.statusCode == 429 -> showMessage("Please wait a moment and try again.") // no automatic retry
                error.isNetworkError -> showMessage("Check your connection.")
                else -> showMessage("Couldn't approve. Please try again.")
            }
        }
    })
```
<details>
    <summary>Using Java</summary>

```java
myAccountClient.approveConsent(consent, key, activity)
    .start(new Callback<ConsentDecision, MyAccountException>() {
        @Override
        public void onSuccess(ConsentDecision result) { /* show success */ }

        @Override
        public void onFailure(@NonNull MyAccountException error) {
            ConsentSigningException local = error.getConsentSigningError();
            if (ConsentSigningException.USER_CANCELLED.equals(local)) {
                // stay on the screen, no error
            } else if (ConsentSigningException.LOCKED_OUT.equals(local)) {
                showMessage("Too many attempts. Try again later.");
            } else if (ConsentSigningException.BIOMETRIC_UNAVAILABLE.equals(local)) {
                showMessage("Set up fingerprint or face unlock to approve.");
            } else if (ConsentSigningException.KEY_INVALIDATED.equals(local)) {
                reRegisterKey(); // see "Recover from key errors"
            } else if (ConsentSigningException.CONSENT_EXPIRED.equals(local)) {
                refreshConsents();
            } else if (local != null) {
                showMessage("Couldn't approve. Please try again.");
            } else if (error.getStatusCode() == 404) {
                refreshConsents(); // expired or no longer exists
            } else if (error.getStatusCode() == 409) {
                refreshConsents(); // already decided
            } else if (error.getStatusCode() == 401) {
                renewMyAccountToken();
            } else if (error.getStatusCode() == 429) {
                showMessage("Please wait a moment and try again."); // no automatic retry
            } else if (error.isNetworkError()) {
                showMessage("Check your connection.");
            } else {
                showMessage("Couldn't approve. Please try again.");
            }
        }
    });
```
</details>

Suggested app behaviour per local error (`consentSigningError`). For local errors, `getCode()` is `a0.sdk.consent_signing.<error>` (e.g. `a0.sdk.consent_signing.user_cancelled`) and `getDescription()` is the local error's message, which helps logging:

| Error | Suggested app behaviour |
|---|---|
| `USER_CANCELLED` | Stay on the consent screen; no error message |
| `LOCKED_OUT` | "Too many attempts, try again later". Offer the device credential if you have a device-credential key |
| `BIOMETRIC_UNAVAILABLE` | Ask the user to set up biometrics (or a screen lock for a device-credential key), or use another key. Also thrown by `ConsentSigningKey.generate` |
| `KEY_INVALIDATED` | Explain that the security settings changed, and register a new key |
| `KEY_NOT_REGISTERED` / `KEY_NOT_FOUND` / `KEY_BELONGS_TO_ANOTHER_USER` | Run key setup again |
| `CONSENT_EXPIRED` | Refresh the consent list |
| `NOT_A_RICH_CONSENT` | Developer error: approve consents without `authorization_details` with the unsigned `approveConsent(consent)` |
| `HARDWARE_UNAVAILABLE` / `PROTECTION_UNSUPPORTED` | The device can't support this protection: choose another, or show an "unsupported device" message |
| `NO_ACTIVITY` | The activity was stopped, or destroyed (e.g. rotated) while the prompt was showing: start the approval again while the screen is in the foreground |
| `REGISTRATION_IN_PROGRESS` | Another registration of the key is running: wait for its result |
| `PROMPT_IN_PROGRESS` | A prompt is already open (e.g. a second tap on Approve): ignore it and wait for the open prompt's result |
| `PROMPT_REQUIRES_ASYNC` / `SIGNING_FAILED` | Generic "Couldn't approve, try again"; log the error code (`error.getCode()`, e.g. `a0.sdk.consent_signing.signing_failed`) |
| `SDK_NOT_INITIALIZED` | Developer error: call `Auth0.getInstance(context, ...)` at app start |

Server errors are a `MyAccountException` with `consentSigningError == null`. Branch on `statusCode`; `getDescription()` has details for debugging.

| `statusCode` | Meaning |
|---|---|
| 400 | Invalid request, e.g. an invalid JWK or signature, a payload mismatch, or an unknown `kid` |
| 401 / 403 | Invalid token, or a missing scope |
| 404 | The consent has expired or doesn't exist, or the key wasn't found |
| 409 | The consent was already decided |
| 422 | The user already has the maximum number of keys (8) |
| 429 | Rate limited |
