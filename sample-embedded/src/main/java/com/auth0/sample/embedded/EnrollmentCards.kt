package com.auth0.sample.embedded

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.auth0.android.embedded.authorize.PhoneDeliveryMethod

/** Offers to start TOTP enrollment. */
@Composable
internal fun EnrollTotpCard(onEnroll: () -> Unit) {
    ActionCard(
        titleRes = R.string.action_enroll_totp,
        detail = null,
        buttonRes = R.string.action_enroll_totp,
        onClick = onEnroll,
    )
}

/**
 * Shows the TOTP secret on screen, offers to hand the `otpauth` [uri] to an authenticator app, and
 * collects the code it generates. The secret, URI, issuer and account name are never logged.
 */
@Composable
internal fun ConfirmTotpCard(
    uri: String,
    secret: String?,
    issuer: String?,
    accountName: String?,
    onConfirm: (String) -> Unit,
) {
    var code by remember { mutableStateOf("") }
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(stringResource(R.string.action_enroll_totp), style = MaterialTheme.typography.titleSmall)
            Spacer(Modifier.height(8.dp))
            if (issuer != null) {
                Text(
                    issuer,
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            if (accountName != null) {
                Text(
                    accountName,
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            if (issuer != null || accountName != null) {
                Spacer(Modifier.height(8.dp))
            }
            QrCode(uri, stringResource(R.string.content_description_totp_qr))
            if (secret != null) {
                Spacer(Modifier.height(20.dp))
                Text(
                    stringResource(R.string.label_totp_secret),
                    style = MaterialTheme.typography.labelMedium,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    secret,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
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
                    onDone = { if (code.isNotBlank()) onConfirm(code.trim()) },
                ),
            )
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = { onConfirm(code.trim()) },
                enabled = code.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.action_confirm_totp))
            }
        }
    }
}

/** Collects a phone number and one of the offered delivery methods to enroll it. */
@Composable
internal fun EnrollPhoneCard(
    deliveryMethods: List<PhoneDeliveryMethod>,
    onEnroll: (String, PhoneDeliveryMethod) -> Unit,
) {
    var phone by remember { mutableStateOf("") }
    var method by remember { mutableStateOf(deliveryMethods.firstOrNull() ?: PhoneDeliveryMethod.TEXT) }
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(stringResource(R.string.action_enroll_phone), style = MaterialTheme.typography.titleSmall)
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = phone,
                onValueChange = { phone = it },
                label = { Text(stringResource(R.string.hint_phone)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Phone,
                    imeAction = ImeAction.Done,
                ),
            )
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
            Button(
                onClick = { onEnroll(phone.trim(), method) },
                enabled = phone.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.action_send_code))
            }
        }
    }
}

/** Shows the push app name and store links, if any, and starts push enrollment. */
@Composable
internal fun EnrollPushCard(appName: String?, appleAppLink: String?, googleAppLink: String?, onEnroll: () -> Unit) {
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(stringResource(R.string.label_enroll_push), style = MaterialTheme.typography.titleSmall)
            if (appName != null) {
                Spacer(Modifier.height(4.dp))
                Text(
                    stringResource(R.string.label_push_app_name, appName),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (appleAppLink != null) {
                Spacer(Modifier.height(4.dp))
                Text(
                    stringResource(R.string.label_push_store_apple, appleAppLink),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (googleAppLink != null) {
                Spacer(Modifier.height(4.dp))
                Text(
                    stringResource(R.string.label_push_store_google, googleAppLink),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Spacer(Modifier.height(12.dp))
            Button(onClick = onEnroll, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.action_enroll_push))
            }
        }
    }
}

/** Offers to generate the first recovery code. */
@Composable
internal fun EnrollRecoveryCodeCard(onEnroll: () -> Unit) {
    ActionCard(
        titleRes = R.string.action_enroll_recovery_code,
        detail = null,
        buttonRes = R.string.action_enroll_recovery_code,
        onClick = onEnroll,
    )
}
