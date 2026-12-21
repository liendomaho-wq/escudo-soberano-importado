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
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.filled.DeveloperBoard
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.PowerOff
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.WarningAmber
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.delay
import ve.soberania.escudo.R
import ve.soberania.escudo.domain.model.DecryptedVaultItem
import ve.soberania.escudo.domain.model.SystemPosture
import ve.soberania.escudo.domain.model.VaultCategory
import ve.soberania.escudo.ui.BackupDialogMode
import ve.soberania.escudo.ui.BovedaUiState
import ve.soberania.escudo.ui.VaultEditorDraft
import ve.soberania.escudo.ui.theme.AmberWarning
import ve.soberania.escudo.ui.theme.CriticalRed
import ve.soberania.escudo.ui.theme.CyberCyan
import ve.soberania.escudo.ui.theme.EscudoMonoTypography
import ve.soberania.escudo.ui.theme.TacticalBorderSubtle
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private const val KEYSTORE_AUTH_WINDOW_MS = 15_000L
private const val CLIPBOARD_CLEAR_WINDOW_MS = 30_000L

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun BovedaScreen(
    uiState: BovedaUiState,
    posture: SystemPosture,
    onBiometricUnlockSuccess: () -> Unit,
    onBiometricAuthError: (String) -> Unit,
    onLockNow: () -> Unit,
    onSelectCategoryFilter: (VaultCategory?) -> Unit,
    onSearchQueryChanged: (String) -> Unit,
    onToggleRevealSecret: (Long) -> Unit,
    onCopySecret: (String) -> Unit,
    onOpenNewEditor: () -> Unit,
    onOpenEditEditor: (DecryptedVaultItem) -> Unit,
    onEditorDraftChanged: (VaultEditorDraft) -> Unit,
    onGeneratePassword: () -> Unit,
    onDismissEditor: () -> Unit,
    onSaveSecretItem: (VaultEditorDraft) -> Unit,
    onDocumentUriPicked: (Uri) -> Unit,
    onOpenDocument: (DecryptedVaultItem) -> Unit,
    onRequestExportDocument: (DecryptedVaultItem) -> Unit,
    onExportDocumentUriPicked: (Uri) -> Unit,
    onOpenBackupExport: () -> Unit,
    onOpenBackupImport: () -> Unit,
    onDismissBackupDialog: () -> Unit,
    onBackupExportUriPicked: (Uri, String) -> Unit,
    onBackupImportUriPicked: (Uri, String) -> Unit,
    onConsumeOpenedDocument: () -> Unit,
    onRequestDeleteItem: (DecryptedVaultItem) -> Unit,
    onConfirmDeleteItem: () -> Unit,
    onDismissDeleteConfirmation: () -> Unit,
    onRequestResetInvalidatedVault: () -> Unit,
    onConfirmResetInvalidatedVault: () -> Unit,
    onDismissResetVaultConfirmation: () -> Unit,
    onDismissMessages: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var lastHandledReauthId by remember { mutableLongStateOf(0L) }

    LaunchedEffect(uiState.reauthTriggerId) {
        if (uiState.reauthTriggerId > lastHandledReauthId) {
            lastHandledReauthId = uiState.reauthTriggerId
            launchBiometricAuth(
                context = context,
                onSuccess = onBiometricUnlockSuccess,
                onError = onBiometricAuthError
            )
        }
    }

    val documentPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            onDocumentUriPicked(uri)
        }
    }

    val exportDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*")
    ) { uri ->
        if (uri != null) {
            onExportDocumentUriPicked(uri)
        }
    }

    var pendingBackupPassword by remember { mutableStateOf("") }
    var pendingBackupExport by remember { mutableStateOf(true) }

    val backupExportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) {
            onBackupExportUriPicked(uri, pendingBackupPassword)
        }
        pendingBackupPassword = ""
    }

    val backupImportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            onBackupImportUriPicked(uri, pendingBackupPassword)
        }
        pendingBackupPassword = ""
    }

    LaunchedEffect(uiState.pendingExportDocumentId) {
        if (uiState.pendingExportDocumentId != null) {
            exportDocumentLauncher.launch("documento_boveda")
        }
    }

    LaunchedEffect(uiState.openedDocument) {
        val opened = uiState.openedDocument ?: return@LaunchedEffect
        runCatching {
            val uri = androidx.core.content.FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                opened.file
            )
            val intent = android.content.Intent(android.content.Intent.ACTION_VIEW).apply {
                setDataAndType(uri, opened.mimeType.ifBlank { "*/*" })
                addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        }
        onConsumeOpenedDocument()
    }

    val headerColor = when {
        uiState.isKeyInvalidated -> MaterialTheme.colorScheme.error
        uiState.isUnlocked -> MaterialTheme.colorScheme.primary
        else -> MaterialTheme.colorScheme.tertiary
    }
    val statusBadge = when {
        uiState.isKeyInvalidated -> "CLAVE INVALIDADA // KEYSTORE"
        uiState.isUnlocked -> "CELDAS DESCIFRADAS // AES-256-GCM"
        else -> "MEMORIA SELLADA // AES-256-GCM"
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
                icon = if (uiState.isUnlocked) Icons.Filled.DeveloperBoard else Icons.Filled.Memory,
                statusBadgeText = statusBadge,
                accentColor = headerColor,
                secondaryBadgeText = "FLAG_SECURE ACTIVO",
                secondaryBadgeColor = CyberCyan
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

            if (uiState.isKeyInvalidated) {
                InvalidatedKeyAlertCard(
                    encryptedItemCount = uiState.encryptedItemCount,
                    isBusy = uiState.isBusy,
                    onRequestReset = onRequestResetInvalidatedVault
                )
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
                    onSearchQueryChanged = onSearchQueryChanged,
                    onToggleRevealSecret = onToggleRevealSecret,
                    onOpenNewEditor = onOpenNewEditor,
                    onOpenEditEditor = onOpenEditEditor,
                    onCopySecret = onCopySecret,
                    onImportDocumentClick = {
                        documentPickerLauncher.launch(arrayOf("*/*"))
                    },
                    onOpenDocument = onOpenDocument,
                    onRequestExportDocument = onRequestExportDocument,
                    onOpenBackupExport = onOpenBackupExport,
                    onOpenBackupImport = onOpenBackupImport,
                    onRequestDeleteItem = onRequestDeleteItem
                )
            }
        }
    }

    val currentDraft = uiState.editorDraft
    if (uiState.isUnlocked && uiState.isEditorOpen && currentDraft != null) {
        VaultSecretEditorDialog(
            draft = currentDraft,
            onDraftChanged = onEditorDraftChanged,
            onGeneratePassword = onGeneratePassword,
            onDismiss = onDismissEditor,
            onSave = { onSaveSecretItem(currentDraft) }
        )
    }

    uiState.itemPendingDeletion?.let { pendingItem ->
        VaultDeleteConfirmationDialog(
            itemTitle = pendingItem.title,
            onConfirm = onConfirmDeleteItem,
            onDismiss = onDismissDeleteConfirmation
        )
    }

    if (uiState.isResetVaultConfirmationOpen) {
        VaultResetConfirmationDialog(
            encryptedItemCount = uiState.encryptedItemCount,
            onConfirm = onConfirmResetInvalidatedVault,
            onDismiss = onDismissResetVaultConfirmation
        )
    }

    uiState.backupDialogMode?.let { mode ->
        VaultBackupPasswordDialog(
            exporting = mode == BackupDialogMode.EXPORT,
            onDismiss = onDismissBackupDialog,
            onConfirm = { password ->
                pendingBackupPassword = password
                pendingBackupExport = mode == BackupDialogMode.EXPORT
                onDismissBackupDialog()
                if (pendingBackupExport) {
                    backupExportLauncher.launch("escudo_boveda_respaldo.esbk")
                } else {
                    backupImportLauncher.launch(arrayOf("*/*"))
                }
            }
        )
    }
}

@Composable
private fun InvalidatedKeyAlertCard(
    encryptedItemCount: Int,
    isBusy: Boolean,
    onRequestReset: () -> Unit
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("boveda_key_invalidated_card"),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.error.copy(alpha = 0.12f),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.WarningAmber,
                    contentDescription = "Alerta de clave invalidada",
                    tint = MaterialTheme.colorScheme.error
                )
                Text(
                    text = "CLAVE DE HARDWARE INVALIDADA",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.error
                )
            }
            Text(
                text = "El sistema operativo invalidó permanentemente la clave de cifrado por seguridad (por ejemplo, al cambiar tus huellas o el bloqueo del teléfono). Los $encryptedItemCount registros existentes no pueden descifrarse.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
            Button(
                onClick = onRequestReset,
                enabled = !isBusy,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .minimumInteractiveComponentSize()
                    .testTag("boveda_reset_vault_button")
            ) {
                Icon(
                    imageVector = Icons.Filled.RestartAlt,
                    contentDescription = null,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text("Reiniciar Bóveda")
            }
        }
    }
}

@Composable
private fun LockedVaultView(
    uiState: BovedaUiState,
    posture: SystemPosture,
    onUnlockClick: () -> Unit
) {
    TacticalSectionCard(title = "CELDAS CRIPTOGRÁFICAS SELLADAS") {
        // Architectural Crypto Cell Grid Preview
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            repeat(4) { idx ->
                val activeCell = idx < uiState.encryptedItemCount.coerceAtMost(4)
                Surface(
                    modifier = Modifier
                        .weight(1f)
                        .height(26.dp),
                    shape = MaterialTheme.shapes.extraSmall,
                    color = if (activeCell) CyberCyan.copy(alpha = 0.14f) else TacticalBorderSubtle,
                    border = BorderStroke(
                        1.dp,
                        if (activeCell) CyberCyan.copy(alpha = 0.6f) else MaterialTheme.colorScheme.outlineVariant
                    )
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Text(
                            text = if (activeCell) "AES-256" else "LIBRE",
                            style = EscudoMonoTypography.badgeTiny,
                            color = if (activeCell) CyberCyan else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        TacticalTelemetryRow(
            label = "Estado de memoria",
            value = if (uiState.isKeyInvalidated) "CLAVE INVALIDADA" else "SELLADA",
            valueColor = if (uiState.isKeyInvalidated) {
                MaterialTheme.colorScheme.error
            } else {
                MaterialTheme.colorScheme.tertiary
            }
        )
        TacticalTelemetryRow(
            label = "Registros cifrados",
            value = uiState.encryptedItemCount.toString(),
            valueColor = MaterialTheme.colorScheme.primary
        )
        TacticalTelemetryRow(
            label = "Almacén de claves",
            value = if (posture.isHardwareKeystoreReady) {
                "AndroidKeyStore // AES-256-GCM"
            } else {
                "NO DISPONIBLE"
            },
            valueColor = if (posture.isHardwareKeystoreReady) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.error
            }
        )
        TacticalTelemetryRow(
            label = "Ventana de autenticación",
            value = "15 s HARDWARE AUTH"
        )
        TacticalTelemetryRow(
            label = "Autobloqueo en segundo plano",
            value = "ACTIVO (ON_PAUSE)"
        )

        if (uiState.hasSuspendedDraft) {
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = "Tienes un borrador suspendido de forma segura; se restaurará al desbloquear.",
                style = EscudoMonoTypography.logSmall,
                color = MaterialTheme.colorScheme.tertiary
            )
        }

        if (uiState.hasPendingDocumentImport) {
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = "Hay un documento pendiente por cifrar en cuanto completes la autenticación.",
                style = EscudoMonoTypography.logSmall,
                color = MaterialTheme.colorScheme.tertiary
            )
        }

        Spacer(modifier = Modifier.height(14.dp))

        Button(
            onClick = onUnlockClick,
            enabled = !uiState.isKeyInvalidated && !uiState.isBusy,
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
    onSearchQueryChanged: (String) -> Unit,
    onToggleRevealSecret: (Long) -> Unit,
    onOpenNewEditor: () -> Unit,
    onOpenEditEditor: (DecryptedVaultItem) -> Unit,
    onCopySecret: (String) -> Unit,
    onImportDocumentClick: () -> Unit,
    onOpenDocument: (DecryptedVaultItem) -> Unit,
    onRequestExportDocument: (DecryptedVaultItem) -> Unit,
    onOpenBackupExport: () -> Unit,
    onOpenBackupImport: () -> Unit,
    onRequestDeleteItem: (DecryptedVaultItem) -> Unit
) {
    var nowEpochMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(uiState.unlockedAtEpochMs, uiState.clipboardCopiedAtEpochMs) {
        while (true) {
            nowEpochMs = System.currentTimeMillis()
            delay(200L)
        }
    }

    TacticalSectionCard(title = "SESIÓN HARDWARE ACTIVA // TEMPORIZADORES") {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Surface(
                shape = MaterialTheme.shapes.extraSmall,
                color = MaterialTheme.colorScheme.primaryContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.5f))
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.Key,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "KEYSTORE // AES-256-GCM",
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
                    imageVector = Icons.Filled.PowerOff,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.boveda_lock_now))
            }
        }

        // Live Keystore 15s Auth Window Decay Bar
        uiState.unlockedAtEpochMs?.let { unlockedAt ->
            val remainingMs = (KEYSTORE_AUTH_WINDOW_MS - (nowEpochMs - unlockedAt)).coerceAtLeast(0L)
            val progress = (remainingMs / KEYSTORE_AUTH_WINDOW_MS.toFloat()).coerceIn(0f, 1f)
            val barColor = when {
                progress <= 0.25f -> CriticalRed
                progress <= 0.55f -> AmberWarning
                else -> CyberCyan
            }
            Spacer(modifier = Modifier.height(12.dp))
            LinearDecayTimerBar(
                label = "VENTANA KEYSTORE (15 s)",
                remainingSeconds = (remainingMs + 999L) / 1000L,
                progress = progress,
                accentColor = barColor,
                expiredLabel = "REAUTENTICACIÓN AL ESCRIBIR"
            )
        }

        // Live 30s Sensitive Clipboard Decay Bar
        uiState.clipboardCopiedAtEpochMs?.let { copiedAt ->
            val remainingMs = (CLIPBOARD_CLEAR_WINDOW_MS - (nowEpochMs - copiedAt)).coerceAtLeast(0L)
            if (remainingMs > 0L) {
                val progress = (remainingMs / CLIPBOARD_CLEAR_WINDOW_MS.toFloat()).coerceIn(0f, 1f)
                Spacer(modifier = Modifier.height(10.dp))
                LinearDecayTimerBar(
                    label = "PORTAPAPELES EFÍMERO (30 s)",
                    remainingSeconds = (remainingMs + 999L) / 1000L,
                    progress = progress,
                    accentColor = AmberWarning,
                    expiredLabel = "LIMPIO"
                )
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

        Spacer(modifier = Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = onOpenBackupExport,
                enabled = !uiState.isBusy,
                modifier = Modifier
                    .weight(1f)
                    .minimumInteractiveComponentSize()
                    .testTag("boveda_export_backup_button")
            ) {
                Text("Exportar respaldo", maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            OutlinedButton(
                onClick = onOpenBackupImport,
                enabled = !uiState.isBusy,
                modifier = Modifier
                    .weight(1f)
                    .minimumInteractiveComponentSize()
                    .testTag("boveda_import_backup_button")
            ) {
                Text("Restaurar respaldo", maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }

    TacticalSectionCard(title = "CELDAS DE DATOS DESCIFRADAS (${uiState.items.size})") {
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

        OutlinedTextField(
            value = uiState.searchQuery,
            onValueChange = onSearchQueryChanged,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("boveda_search_input"),
            label = { Text("Buscar en la bóveda") },
            leadingIcon = {
                Icon(imageVector = Icons.Filled.Search, contentDescription = null)
            },
            singleLine = true
        )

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
                        onOpenDocument = { onOpenDocument(item) },
                        onExportDocument = { onRequestExportDocument(item) },
                        onRequestDelete = { onRequestDeleteItem(item) }
                    )
                }
            }
        }
    }
}

@Composable
private fun LinearDecayTimerBar(
    label: String,
    remainingSeconds: Long,
    progress: Float,
    accentColor: Color,
    expiredLabel: String
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = label,
                style = EscudoMonoTypography.badgeTiny,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = if (remainingSeconds > 0L) "${remainingSeconds}s" else expiredLabel,
                style = EscudoMonoTypography.badgeTiny,
                color = accentColor
            )
        }
        Spacer(modifier = Modifier.height(4.dp))
        LinearProgressIndicator(
            progress = { progress },
            modifier = Modifier
                .fillMaxWidth()
                .height(6.dp),
            color = accentColor,
            trackColor = TacticalBorderSubtle
        )
    }
}

@Composable
private fun VaultItemCard(
    item: DecryptedVaultItem,
    isRevealed: Boolean,
    onToggleReveal: () -> Unit,
    onCopySecret: () -> Unit,
    onEdit: () -> Unit,
    onOpenDocument: () -> Unit,
    onExportDocument: () -> Unit,
    onRequestDelete: () -> Unit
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
        Row(modifier = Modifier.fillMaxWidth()) {
            Box(
                modifier = Modifier
                    .width(4.dp)
                    .height(120.dp)
                    .background(categoryColor)
            )
            Column(
                modifier = Modifier
                    .weight(1f)
                    .padding(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "${item.category.displayName.uppercase(Locale.ROOT)} // CELDA #${item.id}",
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
                                contentDescription = "Copiar secreto como sensible",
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
                    } else {
                        IconButton(
                            onClick = onOpenDocument,
                            modifier = Modifier.testTag("boveda_open_doc_${item.id}")
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.OpenInNew,
                                contentDescription = "Abrir documento",
                                tint = MaterialTheme.colorScheme.primary
                            )
                        }
                        IconButton(
                            onClick = onExportDocument,
                            modifier = Modifier.testTag("boveda_export_doc_${item.id}")
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Download,
                                contentDescription = "Exportar documento",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    IconButton(
                        onClick = onRequestDelete,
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
}

@Composable
private fun VaultSecretEditorDialog(
    draft: VaultEditorDraft,
    onDraftChanged: (VaultEditorDraft) -> Unit,
    onGeneratePassword: () -> Unit,
    onDismiss: () -> Unit,
    onSave: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text(
                text = if (draft.existingId == 0L) "Nuevo registro cifrado" else "Editar registro",
                style = MaterialTheme.typography.titleLarge
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(VaultCategory.CREDENCIAL, VaultCategory.NOTA_TACTICA).forEach { option ->
                        FilterChip(
                            selected = draft.category == option,
                            onClick = { onDraftChanged(draft.copy(category = option)) },
                            modifier = Modifier.testTag("boveda_editor_cat_${option.name}"),
                            label = { Text(option.displayName) }
                        )
                    }
                }

                OutlinedTextField(
                    value = draft.title,
                    onValueChange = { onDraftChanged(draft.copy(title = it)) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("boveda_editor_title_input"),
                    label = { Text("Título") },
                    singleLine = true
                )

                OutlinedTextField(
                    value = draft.secondaryLabel,
                    onValueChange = { onDraftChanged(draft.copy(secondaryLabel = it)) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("boveda_editor_secondary_input"),
                    label = {
                        Text(
                            if (draft.category == VaultCategory.CREDENCIAL) {
                                "Usuario o identificador"
                            } else {
                                "Etiqueta de contexto"
                            }
                        )
                    },
                    singleLine = true
                )

                OutlinedTextField(
                    value = draft.secretContent,
                    onValueChange = { onDraftChanged(draft.copy(secretContent = it)) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("boveda_editor_secret_input"),
                    label = {
                        Text(
                            if (draft.category == VaultCategory.CREDENCIAL) {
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

                if (draft.category == VaultCategory.CREDENCIAL) {
                    OutlinedButton(
                        onClick = onGeneratePassword,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("boveda_generate_password_button")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Password,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Generar contraseña fuerte")
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onSave,
                enabled = draft.title.isNotBlank() && draft.secretContent.isNotBlank(),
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

@Composable
private fun VaultDeleteConfirmationDialog(
    itemTitle: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text(
                text = "Confirmar eliminación",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.error
            )
        },
        text = {
            Text(
                text = "¿Eliminar de forma permanente el registro cifrado \"$itemTitle\" de la bóveda?",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        },
        confirmButton = {
            Button(
                onClick = onConfirm,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError
                ),
                modifier = Modifier.testTag("boveda_confirm_delete_button")
            ) {
                Text("Eliminar")
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("boveda_cancel_delete_button")
            ) {
                Text("Cancelar")
            }
        }
    )
}

@Composable
private fun VaultResetConfirmationDialog(
    encryptedItemCount: Int,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text(
                text = "Confirmar reinicio de bóveda",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.error
            )
        },
        text = {
            Text(
                text = "Se eliminará la clave corrupta en Android Keystore, se purgarán $encryptedItemCount registros irrecuperables de la base de datos local y se generará una clave hardware limpia. Esta acción es irreversible.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        },
        confirmButton = {
            Button(
                onClick = onConfirm,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError
                ),
                modifier = Modifier.testTag("boveda_confirm_reset_button")
            ) {
                Text("Reiniciar Bóveda")
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("boveda_cancel_reset_button")
            ) {
                Text("Cancelar")
            }
        }
    )
}

@Composable
private fun VaultBackupPasswordDialog(
    exporting: Boolean,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    val canConfirm = password.length >= 8 && (!exporting || password == confirm)

    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text(
                text = if (exporting) "Exportar respaldo cifrado" else "Restaurar respaldo cifrado",
                style = MaterialTheme.typography.titleLarge
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = if (exporting) {
                        "Elige una contraseña de al menos 8 caracteres. Sin ella no podrás recuperar la bóveda en otro teléfono."
                    } else {
                        "Introduce la contraseña del respaldo. Los registros se volverán a cifrar con la clave de este teléfono."
                    },
                    style = MaterialTheme.typography.bodyMedium
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("boveda_backup_password_input"),
                    label = { Text("Contraseña del respaldo") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true
                )
                if (exporting) {
                    OutlinedTextField(
                        value = confirm,
                        onValueChange = { confirm = it },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("boveda_backup_password_confirm_input"),
                        label = { Text("Confirmar contraseña") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(password) },
                enabled = canConfirm,
                modifier = Modifier.testTag("boveda_backup_confirm_button")
            ) {
                Text(if (exporting) "Elegir archivo" else "Elegir respaldo")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancelar") }
        }
    )
}

internal fun resolveVaultAllowedAuthenticators(sdkInt: Int = Build.VERSION.SDK_INT): Int {
    return if (sdkInt >= Build.VERSION_CODES.R) {
        BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
    } else {
        BiometricManager.Authenticators.BIOMETRIC_WEAK or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
    }
}

internal fun buildVaultPromptInfo(
    title: String,
    subtitle: String,
    sdkInt: Int = Build.VERSION.SDK_INT
): BiometricPrompt.PromptInfo {
    val allowedAuthenticators = resolveVaultAllowedAuthenticators(sdkInt)
    return BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle(subtitle)
        .setAllowedAuthenticators(allowedAuthenticators)
        .build()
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

    val biometricManager = BiometricManager.from(activity)
    val allowedAuthenticators = resolveVaultAllowedAuthenticators()

    when (biometricManager.canAuthenticate(allowedAuthenticators)) {
        BiometricManager.BIOMETRIC_SUCCESS -> {
            val promptInfo = buildVaultPromptInfo(
                title = activity.getString(R.string.boveda_prompt_title),
                subtitle = activity.getString(R.string.boveda_prompt_subtitle)
            )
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
            prompt.authenticate(promptInfo)
        }

        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> {
            onError("Configura un PIN, patrón o huella en los ajustes de Android para desbloquear la bóveda.")
        }

        BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> {
            onError("El sensor biométrico no está disponible temporalmente. Intenta de nuevo.")
        }

        BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> {
            onError("Se requiere una actualización de seguridad del sistema para autenticar la bóveda.")
        }

        else -> {
            onError("Configura un PIN, patrón o bloqueo de pantalla compatible en los ajustes de Android.")
        }
    }
}

private tailrec fun Context.findFragmentActivity(): FragmentActivity? = when (this) {
    is FragmentActivity -> this
    is ContextWrapper -> baseContext.findFragmentActivity()
    else -> null
}
