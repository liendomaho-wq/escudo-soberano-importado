package ve.soberania.escudo.ui.screens

import android.content.Context
import android.content.ContextWrapper
import android.net.Uri
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import ve.soberania.escudo.R
import ve.soberania.escudo.domain.model.DecryptedVaultItem
import ve.soberania.escudo.domain.model.SystemPosture
import ve.soberania.escudo.domain.model.VaultCategory
import ve.soberania.escudo.ui.BovedaUiState
import ve.soberania.escudo.ui.theme.EscudoMonoTypography
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun BovedaScreen(
    uiState: BovedaUiState,
    posture: SystemPosture,
    onBiometricUnlockSuccess: () -> Unit,
    onBiometricAuthError: (String) -> Unit,
    onLockNow: () -> Unit,
    onSelectCategoryFilter: (VaultCategory?) -> Unit,
    onToggleRevealSecret: (Long) -> Unit,
    onOpenNewEditor: () -> Unit,
    onOpenEditEditor: (DecryptedVaultItem) -> Unit,
    onDismissEditor: () -> Unit,
    onSaveSecretItem: (VaultCategory, String, String, String) -> Unit,
    onDocumentUriPicked: (Uri) -> Unit,
    onDeleteItem: (Long) -> Unit,
    onDismissMessages: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val clipboardManager = LocalClipboardManager.current

    val documentPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            onDocumentUriPicked(uri)
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("screen_boveda"),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Column(
            modifier = Modifier.widthIn(max = 600.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            TacticalScreenHeader(
                moduleTitle = stringResource(R.string.boveda_title),
                moduleSubtitle = stringResource(R.string.boveda_subtitle),
                icon = if (uiState.isUnlocked) Icons.Filled.LockOpen else Icons.Filled.Lock,
                accentColor = if (uiState.isUnlocked) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.tertiary
                }
            )

            AnimatedVisibility(visible = uiState.statusMessage != null || uiState.errorMessage != null) {
                val isError = uiState.errorMessage != null
                val bannerText = uiState.errorMessage ?: uiState.statusMessage.orEmpty()
                val bannerColor = if (isError) {
                    MaterialTheme.colorScheme.error
                } else {
                    MaterialTheme.colorScheme.primary
                }

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.small,
                    color = bannerColor.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, bannerColor.copy(alpha = 0.55f))
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = bannerText,
                            style = EscudoMonoTypography.logSmall,
                            color = bannerColor,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(
                            onClick = onDismissMessages,
                            modifier = Modifier.testTag("boveda_dismiss_message_button")
                        ) {
                            Text("OK")
                        }
                    }
                }
            }

            if (!uiState.isUnlocked) {
                LockedVaultView(
                    uiState = uiState,
                    posture = posture,
                    onUnlockClick = {
                        launchBiometricAuth(
                            context = context,
                            onSuccess = onBiometricUnlockSuccess,
                            onError = onBiometricAuthError
                        )
                    }
                )
            } else {
                UnlockedVaultView(
                    uiState = uiState,
                    onLockNow = onLockNow,
                    onSelectCategoryFilter = onSelectCategoryFilter,
                    onToggleRevealSecret = onToggleRevealSecret,
                    onOpenNewEditor = onOpenNewEditor,
                    onOpenEditEditor = onOpenEditEditor,
                    onCopySecret = { secret ->
                        clipboardManager.setText(AnnotatedString(secret))
                    },
                    onImportDocumentClick = {
                        documentPickerLauncher.launch(arrayOf("*/*"))
                    },
                    onDeleteItem = onDeleteItem
                )
            }
        }
    }

    if (uiState.isEditorOpen) {
        VaultSecretEditorDialog(
            editingItem = uiState.editingItem,
            onDismiss = onDismissEditor,
            onSave = onSaveSecretItem
        )
    }
}

@Composable
private fun LockedVaultView(
    uiState: BovedaUiState,
    posture: SystemPosture,
    onUnlockClick: () -> Unit
) {
    TacticalSectionCard(title = "BÓVEDA SELLADA POR HARDWARE") {
        TacticalTelemetryRow(
            label = "Estado de acceso",
            value = "BLOQUEADA",
            valueColor = MaterialTheme.colorScheme.tertiary
        )
        TacticalTelemetryRow(
            label = "Registros cifrados",
            value = uiState.encryptedItemCount.toString(),
            valueColor = MaterialTheme.colorScheme.primary
        )
        TacticalTelemetryRow(
            label = "Almacén de claves",
            value = if (posture.isHardwareKeystoreReady) "AndroidKeyStore AES-256-GCM" else "NO DISPONIBLE",
            valueColor = if (posture.isHardwareKeystoreReady) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.error
            }
        )
        TacticalTelemetryRow(
            label = "Autobloqueo en segundo plano",
            value = "ACTIVO (ON_PAUSE)"
        )

        if (uiState.hasPendingDocumentImport) {
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = "Hay un documento pendiente por cifrar en cuanto completes el desbloqueo.",
                style = EscudoMonoTypography.logSmall,
                color = MaterialTheme.colorScheme.tertiary
            )
        }

        Spacer(modifier = Modifier.height(14.dp))

        Button(
            onClick = onUnlockClick,
            modifier = Modifier
                .fillMaxWidth()
                .minimumInteractiveComponentSize()
                .testTag("boveda_unlock_button"),
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary
            )
        ) {
            Icon(
                imageVector = Icons.Filled.Fingerprint,
                contentDescription = null,
                modifier = Modifier.size(22.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = stringResource(R.string.boveda_unlock),
                style = MaterialTheme.typography.labelLarge
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun UnlockedVaultView(
    uiState: BovedaUiState,
    onLockNow: () -> Unit,
    onSelectCategoryFilter: (VaultCategory?) -> Unit,
    onToggleRevealSecret: (Long) -> Unit,
    onOpenNewEditor: () -> Unit,
    onOpenEditEditor: (DecryptedVaultItem) -> Unit,
    onCopySecret: (String) -> Unit,
    onImportDocumentClick: () -> Unit,
    onDeleteItem: (Long) -> Unit
) {
    TacticalSectionCard(title = "SESIÓN SEGURA ACTIVA") {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Surface(
                shape = MaterialTheme.shapes.small,
                color = MaterialTheme.colorScheme.primaryContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.5f))
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.Shield,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "PANTALLA PROTEGIDA • FLAG_SECURE",
                        style = EscudoMonoTypography.badgeTiny,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }

            OutlinedButton(
                onClick = onLockNow,
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .testTag("boveda_lock_now_button")
            ) {
                Icon(
                    imageVector = Icons.Filled.Lock,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.boveda_lock_now))
            }
        }

        if (uiState.isBusy) {
            Spacer(modifier = Modifier.height(10.dp))
            LinearProgressIndicator(
                modifier = Modifier.fillMaxWidth(),
                color = MaterialTheme.colorScheme.primary
            )
        }

        Spacer(modifier = Modifier.height(12.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Button(
                onClick = onOpenNewEditor,
                enabled = !uiState.isBusy,
                modifier = Modifier
                    .weight(1f)
                    .minimumInteractiveComponentSize()
                    .testTag("boveda_new_item_button")
            ) {
                Icon(
                    imageVector = Icons.Filled.Add,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.boveda_new_secret),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            OutlinedButton(
                onClick = onImportDocumentClick,
                enabled = !uiState.isBusy,
                modifier = Modifier
                    .weight(1f)
                    .minimumInteractiveComponentSize()
                    .testTag("boveda_import_doc_button")
            ) {
                Icon(
                    imageVector = Icons.Filled.UploadFile,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = stringResource(R.string.boveda_import_doc),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }

    TacticalSectionCard(title = "REGISTROS DESCIFRADOS (${uiState.items.size})") {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            FilterChip(
                selected = uiState.selectedFilter == null,
                onClick = { onSelectCategoryFilter(null) },
                modifier = Modifier.testTag("boveda_filter_all"),
                label = { Text("Todos") },
                colors = FilterChipDefaults.filterChipColors(
                    selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                    selectedLabelColor = MaterialTheme.colorScheme.primary
                )
            )
            VaultCategory.entries.forEach { category ->
                FilterChip(
                    selected = uiState.selectedFilter == category,
                    onClick = { onSelectCategoryFilter(category) },
                    modifier = Modifier.testTag("boveda_filter_${category.name.lowercase(Locale.ROOT)}"),
                    label = { Text(category.displayName) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                        selectedLabelColor = MaterialTheme.colorScheme.primary
                    )
                )
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        if (uiState.items.isEmpty()) {
            Text(
                text = stringResource(R.string.boveda_empty_unlocked),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                uiState.items.forEach { item ->
                    VaultItemCard(
                        item = item,
                        isRevealed = item.id in uiState.revealedItemIds,
                        onToggleReveal = { onToggleRevealSecret(item.id) },
                        onCopySecret = { onCopySecret(item.secretContent) },
                        onEdit = { onOpenEditEditor(item) },
                        onDelete = { onDeleteItem(item.id) }
                    )
                }
            }
        }
    }
}

@Composable
private fun VaultItemCard(
    item: DecryptedVaultItem,
    isRevealed: Boolean,
    onToggleReveal: () -> Unit,
    onCopySecret: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    val dateFormatter = remember { SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.US) }
    val updatedText = remember(item.updatedAtEpochMs) {
        dateFormatter.format(Date(item.updatedAtEpochMs))
    }

    val categoryColor = when (item.category) {
        VaultCategory.CREDENCIAL -> MaterialTheme.colorScheme.primary
        VaultCategory.NOTA_TACTICA -> MaterialTheme.colorScheme.tertiary
        VaultCategory.DOCUMENTO -> MaterialTheme.colorScheme.secondary
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("boveda_item_card_${item.id}"),
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surfaceContainerLowest,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = item.category.displayName.uppercase(Locale.ROOT),
                    style = EscudoMonoTypography.badgeTiny,
                    color = categoryColor
                )
                Text(
                    text = updatedText,
                    style = EscudoMonoTypography.logSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Spacer(modifier = Modifier.height(6.dp))

            Text(
                text = item.title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface
            )

            if (item.secondaryLabel.isNotBlank()) {
                Text(
                    text = item.secondaryLabel,
                    style = EscudoMonoTypography.logSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Spacer(modifier = Modifier.height(8.dp))

            if (item.category == VaultCategory.DOCUMENTO) {
                Text(
                    text = "Tamaño: ${item.fileSizeBytes} bytes • Cifrado AES-256-GCM",
                    style = EscudoMonoTypography.logSmall,
                    color = MaterialTheme.colorScheme.primary
                )
            } else {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.extraSmall,
                    color = MaterialTheme.colorScheme.surface
                ) {
                    Text(
                        text = if (isRevealed) item.secretContent else "••••••••••••••••",
                        style = EscudoMonoTypography.addressMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)
                    )
                }
            }

            if (item.sha256Hex.isNotEmpty()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "SHA-256: ${item.sha256Hex.take(24)}...",
                    style = EscudoMonoTypography.badgeTiny,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Spacer(modifier = Modifier.height(6.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (item.category != VaultCategory.DOCUMENTO) {
                    IconButton(
                        onClick = onToggleReveal,
                        modifier = Modifier.testTag("boveda_toggle_reveal_${item.id}")
                    ) {
                        Icon(
                            imageVector = if (isRevealed) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                            contentDescription = if (isRevealed) "Ocultar secreto" else "Mostrar secreto",
                            tint = MaterialTheme.colorScheme.primary
                        )
                    }
                    IconButton(
                        onClick = onCopySecret,
                        modifier = Modifier.testTag("boveda_copy_${item.id}")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.ContentCopy,
                            contentDescription = "Copiar secreto",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(
                        onClick = onEdit,
                        modifier = Modifier.testTag("boveda_edit_${item.id}")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Edit,
                            contentDescription = "Editar registro",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                IconButton(
                    onClick = onDelete,
                    modifier = Modifier.testTag("boveda_delete_${item.id}")
                ) {
                    Icon(
                        imageVector = Icons.Filled.DeleteOutline,
                        contentDescription = "Eliminar registro",
                        tint = MaterialTheme.colorScheme.error
                    )
                }
            }
        }
    }
}

@Composable
private fun VaultSecretEditorDialog(
    editingItem: DecryptedVaultItem?,
    onDismiss: () -> Unit,
    onSave: (VaultCategory, String, String, String) -> Unit
) {
    var category by remember(editingItem) {
        mutableStateOf(
            editingItem?.category?.takeIf { it != VaultCategory.DOCUMENTO }
                ?: VaultCategory.CREDENCIAL
        )
    }
    var title by remember(editingItem) { mutableStateOf(editingItem?.title.orEmpty()) }
    var secondaryLabel by remember(editingItem) {
        mutableStateOf(editingItem?.secondaryLabel.orEmpty())
    }
    var secretContent by remember(editingItem) {
        mutableStateOf(editingItem?.secretContent.orEmpty())
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text(
                text = if (editingItem == null) "Nuevo registro cifrado" else "Editar registro",
                style = MaterialTheme.typography.titleLarge
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(VaultCategory.CREDENCIAL, VaultCategory.NOTA_TACTICA).forEach { option ->
                        FilterChip(
                            selected = category == option,
                            onClick = { category = option },
                            modifier = Modifier.testTag("boveda_editor_cat_${option.name}"),
                            label = { Text(option.displayName) }
                        )
                    }
                }

                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("boveda_editor_title_input"),
                    label = { Text("Título") },
                    singleLine = true
                )

                OutlinedTextField(
                    value = secondaryLabel,
                    onValueChange = { secondaryLabel = it },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("boveda_editor_secondary_input"),
                    label = {
                        Text(
                            if (category == VaultCategory.CREDENCIAL) {
                                "Usuario o identificador"
                            } else {
                                "Etiqueta de contexto"
                            }
                        )
                    },
                    singleLine = true
                )

                OutlinedTextField(
                    value = secretContent,
                    onValueChange = { secretContent = it },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("boveda_editor_secret_input"),
                    label = {
                        Text(
                            if (category == VaultCategory.CREDENCIAL) {
                                "Contraseña o clave secreta"
                            } else {
                                "Contenido de la nota táctica"
                            }
                        )
                    },
                    textStyle = EscudoMonoTypography.addressMedium,
                    minLines = 3,
                    maxLines = 6
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(category, title, secondaryLabel, secretContent) },
                enabled = title.isNotBlank() && secretContent.isNotBlank(),
                modifier = Modifier.testTag("boveda_editor_save_button")
            ) {
                Text("Cifrar y guardar")
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("boveda_editor_cancel_button")
            ) {
                Text("Cancelar")
            }
        }
    )
}

private fun launchBiometricAuth(
    context: Context,
    onSuccess: () -> Unit,
    onError: (String) -> Unit
) {
    val activity = context.findFragmentActivity()
    if (activity == null) {
        onError("No se pudo iniciar la autenticación biométrica en este contexto.")
        return
    }

    val authenticators = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
    } else {
        BiometricManager.Authenticators.BIOMETRIC_WEAK or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
    }

    val biometricManager = BiometricManager.from(activity)
    when (biometricManager.canAuthenticate(authenticators)) {
        BiometricManager.BIOMETRIC_SUCCESS -> Unit
        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> {
            onError("Configura una huella, patrón o PIN de bloqueo en los ajustes de Android para usar la bóveda.")
            return
        }
        else -> {
            onError("Autenticación biométrica o credencial del dispositivo no disponible en este equipo.")
            return
        }
    }

    val executor = ContextCompat.getMainExecutor(activity)
    val prompt = BiometricPrompt(
        activity,
        executor,
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                super.onAuthenticationSucceeded(result)
                onSuccess()
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                super.onAuthenticationError(errorCode, errString)
                onError("Autenticación cancelada o fallida ($errorCode): $errString")
            }

            override fun onAuthenticationFailed() {
                super.onAuthenticationFailed()
                onError("Credencial biométrica no reconocida. Intenta de nuevo.")
            }
        }
    )

    val promptInfo = BiometricPrompt.PromptInfo.Builder()
        .setTitle(activity.getString(R.string.boveda_prompt_title))
        .setSubtitle(activity.getString(R.string.boveda_prompt_subtitle))
        .setAllowedAuthenticators(authenticators)
        .build()

    prompt.authenticate(promptInfo)
}

private tailrec fun Context.findFragmentActivity(): FragmentActivity? = when (this) {
    is FragmentActivity -> this
    is ContextWrapper -> baseContext.findFragmentActivity()
    else -> null
}
