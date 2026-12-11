package com.auth0.sample.embedded

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.auth0.android.embedded.EmbeddedAuthError
import com.auth0.android.embedded.EmbeddedAuthException
import com.auth0.android.embedded.authorize.NextAction
import com.auth0.android.embedded.authorize.OtpChannel
import com.auth0.android.embedded.authorize.OtpType
import com.auth0.android.embedded.authorize.SignupPasswordComplexity
import com.auth0.android.embedded.authorize.PhoneDeliveryMethod
import com.auth0.android.embedded.authorize.SignupPassword
import com.auth0.android.embedded.authorize.SignupIdentifier
import com.auth0.android.embedded.passkey.SignupPasskey
import com.auth0.android.result.Credentials

@OptIn(ExperimentalMaterial3Api::class)
@Composable
public fun AuthorizeScreen(
    viewModel: EmbeddedViewModel = viewModel(),
    initialConnection: String,
) {
    val state by viewModel.authorizeState.collectAsStateWithLifecycle()
    var connection by rememberSaveable { mutableStateOf(initialConnection) }
    val isLoading = state is AuthorizeUiState.Loading
    val isIdle = state is AuthorizeUiState.Idle

    val canStart = isIdle && connection.isNotBlank()
    val startAuthorize = { viewModel.startAuthorize(connection.trim()) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.title_screen)) },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    titleContentColor = MaterialTheme.colorScheme.onPrimary,
                ),
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 20.dp, vertical = 16.dp)
                .verticalScroll(rememberScrollState()),
        ) {
            OutlinedTextField(
                value = connection,
                onValueChange = { connection = it },
                label = { Text(stringResource(R.string.hint_connection_required)) },
                singleLine = true,
                enabled = isIdle,
                modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { if (canStart) startAuthorize() }),
            )

            Spacer(Modifier.height(24.dp))

            Button(
                onClick = startAuthorize,
                enabled = canStart,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp),
            ) {
                if (isLoading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary,
                    )
                    Spacer(Modifier.width(12.dp))
                    Text(stringResource(R.string.status_authorizing))
                } else {
                    Text(stringResource(R.string.action_start_authorize))
                }
            }

            Spacer(Modifier.height(28.dp))

            when (val current = state) {
                AuthorizeUiState.Idle -> InfoCard(stringResource(R.string.status_idle_authorize))
                AuthorizeUiState.Loading -> InfoCard(stringResource(R.string.status_authorizing))
                is AuthorizeUiState.Polling -> {
                    InfoCard(stringResource(R.string.status_waiting_for_push))
                    if (current.otherActions.isNotEmpty()) {
                        Spacer(Modifier.height(20.dp))
                        ActionsSection(current.otherActions, viewModel)
                    }
                }
                is AuthorizeUiState.ActionsAvailable -> ActionsSection(current.actions, viewModel, current.reason, current.customMessage, current.customCode)
                is AuthorizeUiState.Authenticated -> InfoCard(formatCredentials(current.credentials))
                is AuthorizeUiState.Failed -> InfoCard(formatError(current.error))
                is AuthorizeUiState.Message -> InfoCard(current.text)
            }

            if (!isIdle && !isLoading) {
                Spacer(Modifier.height(20.dp))
                OutlinedButton(
                    onClick = { viewModel.resetAuthorize() },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.action_start_over))
                }
            }
        }
    }
}

@Composable
private fun ActionsSection(
    actions: List<NextAction>,
    viewModel: EmbeddedViewModel,
    reason: EmbeddedAuthError.InsufficientAuthorization.Reason = EmbeddedAuthError.InsufficientAuthorization.Reason.NONE,
    customMessage: String? = null,
    customCode: String? = null,
) {
    val message = customMessage ?: reason.messageRes()?.let { stringResource(it) }
    message?.let {
        Text(
            text = it,
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodyMedium,
        )
    }
    customCode?.let {
        Text(
            text = stringResource(R.string.label_custom_error_code, it),
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodySmall,
        )
    }
    if (message != null || customCode != null) {
        Spacer(Modifier.height(12.dp))
    }
    Text(
        text = stringResource(R.string.label_choose_action),
        style = MaterialTheme.typography.titleMedium,
    )
    Spacer(Modifier.height(12.dp))
    actions.forEach { action ->
        when (action) {
            NextAction.IdentifyEmail -> IdentifyCard(
                labelRes = R.string.action_identify_email,
                hintRes = R.string.hint_email,
                keyboardType = KeyboardType.Email,
                submitRes = R.string.action_submit,
                onSubmit = { viewModel.identifyEmail(it) },
            )

            NextAction.IdentifyPhone -> IdentifyCard(
                labelRes = R.string.action_identify_phone,
                hintRes = R.string.hint_phone,
                keyboardType = KeyboardType.Phone,
                submitRes = R.string.action_submit,
                onSubmit = { viewModel.identifyPhone(it) },
            )

            NextAction.IdentifyUsername -> IdentifyCard(
                labelRes = R.string.action_identify_username,
                hintRes = R.string.hint_username,
                keyboardType = KeyboardType.Text,
                submitRes = R.string.action_submit,
                onSubmit = { viewModel.identifyUsername(it) },
            )

            NextAction.VerifyPassword -> VerifyPasswordCard(
                onVerify = { viewModel.verifyPassword(it) },
            )

            is NextAction.VerifyPasskey -> PasskeyCard(
                rpId = action.options.rpId,
                requestJson = action.requestJson,
                onAssertion = { viewModel.verifyPasskey(it) },
            )

            is NextAction.ChallengeEmail -> ChallengeEmailCard(
                identifier = action.identifier,
                onChallenge = { viewModel.challengeEmail(action.index) },
            )

            is NextAction.VerifyOtp -> VerifyOtpCard(
                channel = action.channel,
                identifier = action.identifier,
                onVerify = { code, type -> viewModel.verifyOtp(code, type) },
            )

            is NextAction.ChallengePhone -> ChallengePhoneCard(
                identifier = action.identifier,
                deliveryMethods = action.deliveryMethods,
                onChallenge = { method -> viewModel.challengePhone(action.index, method) },
            )

            is NextAction.ChallengePush -> ActionCard(
                titleRes = R.string.action_challenge_push,
                detail = action.name,
                buttonRes = R.string.action_challenge_push,
                onClick = { viewModel.challengePush(action.index) },
            )

            is NextAction.VerifyOob -> ActionCard(
                titleRes = R.string.label_push_sent,
                detail = action.uri?.let { stringResource(R.string.label_push_enrollment_uri, it) },
                buttonRes = R.string.action_check_push,
                onClick = { viewModel.verifyPush(action.pollInMs) },
                qrContent = action.uri,
                qrDescription = stringResource(R.string.content_description_push_qr),
            )

            NextAction.VerifyRecoveryCode -> VerifyRecoveryCodeCard(
                onVerify = { viewModel.verifyRecoveryCode(it) },
            )

            is NextAction.ConfirmRecoveryCode -> ActionCard(
                titleRes = R.string.label_new_recovery_code,
                detail = action.newCode,
                buttonRes = R.string.action_confirm_recovery_code,
                onClick = { viewModel.confirmRecoveryCode() },
            )

            is NextAction.Signup -> ActionCard(
                titleRes = R.string.label_signup,
                detail = signupIdentifiersDetail(action.identifiers),
                buttonRes = R.string.action_signup,
                onClick = { viewModel.signup() },
            )

            is NextAction.ConfirmSignup -> ConfirmSignupCard(
                password = action.password,
                passkey = action.passkey,
                onConfirm = { viewModel.confirmSignup(it) },
                onPasskey = { viewModel.confirmSignupWithPasskey(it) },
            )

            NextAction.EnrollTotp -> EnrollTotpCard(onEnroll = { viewModel.enrollTotp() })

            is NextAction.ConfirmTotp -> ConfirmTotpCard(
                uri = action.totp.uri,
                secret = action.totp.secret,
                issuer = action.totp.issuer,
                accountName = action.totp.accountName,
                onConfirm = { viewModel.confirmTotp(it) },
            )

            is NextAction.EnrollPhone -> EnrollPhoneCard(
                deliveryMethods = action.deliveryMethods,
                onEnroll = { phone, method -> viewModel.enrollPhone(phone, method) },
            )

            is NextAction.EnrollPush -> EnrollPushCard(
                appName = action.appName,
                appleAppLink = action.appleAppLink,
                googleAppLink = action.googleAppLink,
                onEnroll = { viewModel.enrollPush() },
            )

            NextAction.EnrollRecoveryCode -> EnrollRecoveryCodeCard(
                onEnroll = { viewModel.enrollRecoveryCode() },
            )

            is NextAction.Unknown -> InfoCard(
                stringResource(R.string.label_unsupported_action, action.rawAction),
            )
        }
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun IdentifyCard(
    labelRes: Int,
    hintRes: Int,
    keyboardType: KeyboardType,
    submitRes: Int,
    onSubmit: (String) -> Unit,
) {
    var value by rememberSaveable(labelRes) { mutableStateOf("") }
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(stringResource(labelRes), style = MaterialTheme.typography.titleSmall)
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = value,
                onValueChange = { value = it },
                label = { Text(stringResource(hintRes)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = keyboardType,
                    imeAction = ImeAction.Done,
                ),
                keyboardActions = KeyboardActions(
                    onDone = { if (value.isNotBlank()) onSubmit(value.trim()) },
                ),
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { onSubmit(value.trim()) },
                enabled = value.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(submitRes))
            }
        }
    }
}

@Composable
private fun ChallengeEmailCard(identifier: String, onChallenge: () -> Unit) {
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                stringResource(R.string.action_challenge_email),
                style = MaterialTheme.typography.titleSmall,
            )
            Spacer(Modifier.height(4.dp))
            Text(identifier, style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(12.dp))
            Button(onClick = onChallenge, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.action_challenge_email))
            }
        }
    }
}

@Composable
private fun ChallengePhoneCard(
    identifier: String,
    deliveryMethods: List<PhoneDeliveryMethod>,
    onChallenge: (PhoneDeliveryMethod) -> Unit,
) {
    var method by remember { mutableStateOf(deliveryMethods.firstOrNull() ?: PhoneDeliveryMethod.TEXT) }
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                stringResource(R.string.action_challenge_phone),
                style = MaterialTheme.typography.titleSmall,
            )
            Spacer(Modifier.height(4.dp))
            Text(identifier, style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                deliveryMethods.forEach { option ->
                    FilterChip(
                        selected = method == option,
                        onClick = { method = option },
                        label = { Text(option.name) },
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            Button(onClick = { onChallenge(method) }, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.action_challenge_phone))
            }
        }
    }
}

/** A titled card with optional detail text and a single action button. */
@Composable
internal fun ActionCard(
    titleRes: Int,
    detail: String?,
    buttonRes: Int,
    onClick: () -> Unit,
    qrContent: String? = null,
    qrDescription: String? = null,
) {
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(stringResource(titleRes), style = MaterialTheme.typography.titleSmall)
            if (qrContent != null && qrDescription != null) {
                Spacer(Modifier.height(8.dp))
                QrCode(qrContent, qrDescription)
            }
            if (detail != null) {
                Spacer(Modifier.height(4.dp))
                Text(detail, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
            }
            Spacer(Modifier.height(12.dp))
            Button(onClick = onClick, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(buttonRes))
            }
        }
    }
}

/** The password is submitted as typed — never trimmed — and masked on screen. */
@Composable
private fun VerifyPasswordCard(onVerify: (String) -> Unit) {
    var password by remember { mutableStateOf("") }
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                stringResource(R.string.action_verify_password),
                style = MaterialTheme.typography.titleSmall,
            )
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text(stringResource(R.string.hint_password)) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Done,
                ),
                keyboardActions = KeyboardActions(
                    onDone = { if (password.isNotEmpty()) onVerify(password) },
                ),
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { onVerify(password) },
                enabled = password.isNotEmpty(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.action_verify))
            }
        }
    }
}

@Composable
private fun ConfirmSignupCard(
    password: SignupPassword?,
    passkey: SignupPasskey?,
    onConfirm: (String?) -> Unit,
    onPasskey: (String) -> Unit,
) {
    var value by remember { mutableStateOf("") }
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                stringResource(R.string.label_confirm_signup),
                style = MaterialTheme.typography.titleSmall,
            )
            if (password != null) {
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = value,
                    onValueChange = { value = it },
                    label = {
                        Text(
                            stringResource(
                                if (password.required) R.string.hint_new_password else R.string.hint_new_password_optional
                            )
                        )
                    },
                    supportingText = { Text(passwordRules(password.complexity)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Done,
                    ),
                )
            }
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { onConfirm(value.takeIf { password != null }) },
                enabled = password == null || !password.required || value.isNotEmpty(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.action_confirm_signup))
            }
            if (passkey != null) {
                Spacer(Modifier.height(8.dp))
                SignupPasskeyButton(requestJson = passkey.requestJson, onRegistration = onPasskey)
            }
        }
    }
}

private fun passwordRules(complexity: SignupPasswordComplexity): String = buildString {
    append("At least ${complexity.minLength} characters")
    if (complexity.characterTypes.isNotEmpty()) {
        append(", with ")
        append(complexity.characterTypes.joinToString(", ") { it.name.lowercase() })
    }
}

@Composable
private fun VerifyRecoveryCodeCard(onVerify: (String) -> Unit) {
    var code by remember { mutableStateOf("") }
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                stringResource(R.string.action_verify_recovery_code),
                style = MaterialTheme.typography.titleSmall,
            )
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = code,
                onValueChange = { code = it },
                label = { Text(stringResource(R.string.hint_recovery_code)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(
                    onDone = { if (code.isNotBlank()) onVerify(code.trim()) },
                ),
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { onVerify(code.trim()) },
                enabled = code.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.action_verify))
            }
        }
    }
}

@Composable
private fun VerifyOtpCard(channel: OtpChannel, identifier: String?, onVerify: (String, OtpType) -> Unit) {
    var code by rememberSaveable { mutableStateOf("") }
    var type by remember(channel) {
        mutableStateOf(if (channel == OtpChannel.TOTP) OtpType.TOTP else OtpType.OOB)
    }
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                stringResource(R.string.action_verify_otp),
                style = MaterialTheme.typography.titleSmall,
            )
            if (identifier != null) {
                Spacer(Modifier.height(4.dp))
                Text(identifier, style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = type == OtpType.OOB,
                    onClick = { type = OtpType.OOB },
                    label = { Text("OOB") },
                )
                FilterChip(
                    selected = type == OtpType.TOTP,
                    onClick = { type = OtpType.TOTP },
                    label = { Text("TOTP") },
                )
            }
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = code,
                onValueChange = { code = it },
                label = { Text(stringResource(R.string.hint_otp)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.NumberPassword,
                    imeAction = ImeAction.Done,
                ),
                keyboardActions = KeyboardActions(
                    onDone = { if (code.isNotBlank()) onVerify(code.trim(), type) },
                ),
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { onVerify(code.trim(), type) },
                enabled = code.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.action_verify))
            }
        }
    }
}

@Composable
private fun InfoCard(text: String) {
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.Top) {
            Text(
                text = text,
                style = MaterialTheme.typography.bodyMedium,
                fontFamily = FontFamily.Monospace,
            )
        }
    }
}

// The multi-step flow ends here; show only non-sensitive fields — never the token values.
private fun formatCredentials(credentials: Credentials): String = buildString {
    appendLine("Authenticated ✓")
    appendLine()
    appendLine("token type:   ${credentials.type}")
    appendLine("scope:        ${credentials.scope ?: "(none)"}")
    appendLine("expires at:   ${credentials.expiresAt}")
    appendLine("refresh token: ${if (credentials.refreshToken != null) "present" else "absent"}")
}

private fun formatError(error: EmbeddedAuthException): String = buildString {
    appendLine(explain(error.error))
    appendLine()
    appendLine("code:        ${error.code}")
    appendLine("description: ${error.description}")
    error.customErrorCode?.let { appendLine("custom code:    $it") }
    error.customErrorMessage?.let { appendLine("custom message: $it") }
    appendLine("HTTP status: ${error.statusCode}")
    // Surface the underlying cause chain — client-side parse errors hide here, not in code/description.
    var cause = error.cause
    if (cause != null) {
        appendLine()
        appendLine("cause:")
        while (cause != null) {
            appendLine("  • ${cause::class.java.simpleName}: ${cause.message}")
            cause = cause.cause
        }
    }
}

private fun signupIdentifiersDetail(identifiers: List<SignupIdentifier>): String =
    identifiers.joinToString { identifier ->
        val name = identifier.type.name.lowercase()
        if (identifier.required) "$name (required)" else "$name (optional)"
    }

/**
 * Turns the typed [EmbeddedAuthError] into a user-facing headline. Note the trailing `else`:
 * future flows (MFA, passkeys) add variants, and the catch-all keeps this compiling when they do.
 */
private fun explain(error: EmbeddedAuthError): String = when (error) {
    is EmbeddedAuthError.InsufficientAuthorization -> "More steps are required to continue."
    EmbeddedAuthError.TooManyWrongOtpAttempts,
    EmbeddedAuthError.ChallengeExpired,
    EmbeddedAuthError.SessionExpired -> "This flow can't continue — start over."
    EmbeddedAuthError.AuthorizationRejected -> "The push notification was denied."
    EmbeddedAuthError.NoEligibleFactors -> "No enrolled factor can satisfy this login."
    EmbeddedAuthError.TooManyAuthenticators -> "You already have the maximum number of authenticators."
    EmbeddedAuthError.ConsentRequired -> "Consent is required, which this flow can't collect."
    EmbeddedAuthError.PasswordLeaked -> "This password appeared in a data breach — reset it and try again."
    EmbeddedAuthError.NoNextSteps -> "No further steps are available to continue — start over."
    EmbeddedAuthError.TooManyResendAttempts -> "Too many codes were sent to this identifier — start over later."
    EmbeddedAuthError.TooManyAttempts,
    EmbeddedAuthError.TooManyLogins,
    EmbeddedAuthError.IpBlocked -> "Rate limited — try again later."
    EmbeddedAuthError.Network -> "The request didn't reach the server — check your connection and retry."
    EmbeddedAuthError.InvalidInput -> "The input was rejected before it was sent — start over."
    else -> "Authorize step failed."
}

private fun EmbeddedAuthError.InsufficientAuthorization.Reason.messageRes(): Int? = when (this) {
    EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_IDENTIFIER_OR_PASSWORD -> R.string.error_invalid_identifier_or_password
    EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_CODE -> R.string.error_invalid_code
    EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_REQUIRED -> R.string.error_password_required
    EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_NOT_ACCEPTED -> R.string.error_password_not_accepted
    EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PASSWORD -> R.string.error_invalid_password
    EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_IDENTIFIER_OR_CODE -> R.string.error_invalid_identifier_or_code
    EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PASSKEY -> R.string.error_invalid_passkey
    EmbeddedAuthError.InsufficientAuthorization.Reason.PASSKEY_REGISTRATION_FAILED -> R.string.error_passkey_registration_failed
    EmbeddedAuthError.InsufficientAuthorization.Reason.INVALID_PHONE -> R.string.error_invalid_phone
    EmbeddedAuthError.InsufficientAuthorization.Reason.TOO_MANY_REQUESTS -> R.string.error_too_many_requests
    EmbeddedAuthError.InsufficientAuthorization.Reason.ENROLLMENT_EXPIRED -> R.string.error_enrollment_expired
    EmbeddedAuthError.InsufficientAuthorization.Reason.VALIDATION_ERROR -> R.string.error_validation_error
    EmbeddedAuthError.InsufficientAuthorization.Reason.CUSTOM_FIELDS_MAX_SIZE_EXCEEDED -> R.string.error_custom_fields_max_size_exceeded
    EmbeddedAuthError.InsufficientAuthorization.Reason.PASSWORD_LEAKED -> R.string.error_password_leaked
    else -> null
}
