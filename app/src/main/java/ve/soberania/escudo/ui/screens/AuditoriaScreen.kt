package ve.soberania.escudo.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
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
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.PictureAsPdf
import androidx.compose.material.icons.filled.PublicOff
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.TaskAlt
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.WifiProtectedSetup
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import ve.soberania.escudo.R
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.data.local.WhitelistEntity
import ve.soberania.escudo.domain.model.SecurityProfile
import ve.soberania.escudo.ui.AuditoriaUiState
import ve.soberania.escudo.ui.theme.EscudoMonoTypography
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun AuditoriaScreen(
    uiState: AuditoriaUiState,
    onSelectProfile: (SecurityProfile) -> Unit,
    onWhitelistInputChanged: (String) -> Unit,
    onWhitelistSearchChanged: (String) -> Unit,
    onAddWhitelistDomain: () -> Unit,
    onRequestRemoveWhitelistDomain: (String) -> Unit,
    onConfirmRemoveWhitelistDomain: () -> Unit,
    onDismissRemoveWhitelistConfirmation: () -> Unit,
    onExportPdfToUri: (Uri) -> Unit,
    onSharePdfClick: () -> Unit,
    onConsumeSharePdf: () -> Unit,
    onSha256Copied: () -> Unit,
    onRequestClearLogs: () -> Unit,
    onConfirmClearLogs: () -> Unit,
    onDismissClearLogsConfirmation: () -> Unit,
    onDismissMessages: () -> Unit,
    onReplayStartGuide: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val clipboardManager = LocalClipboardManager.current

    val createPdfLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/pdf")
    ) { uri ->
        if (uri != null) {
            onExportPdfToUri(uri)
        }
    }

    LaunchedEffect(uiState.pendingSharePdfUri) {
        val shareUri = uiState.pendingSharePdfUri ?: return@LaunchedEffect
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "application/pdf"
            putExtra(Intent.EXTRA_STREAM, shareUri)
            putExtra(
                Intent.EXTRA_SUBJECT,
                "Escudo Soberano - Reporte Técnico de Auditoría DNS"
            )
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        val chooser = Intent.createChooser(sendIntent, "Compartir reporte técnico PDF")
        runCatching { context.startActivity(chooser) }
        onConsumeSharePdf()
    }

    val activeAccent = profileAccentColor(uiState.activeProfile)

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("screen_auditoria"),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Column(
            modifier = Modifier.widthIn(max = 600.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            TacticalScreenHeader(
                moduleTitle = stringResource(R.string.auditoria_title),
                moduleSubtitle = stringResource(R.string.auditoria_subtitle),
                icon = Icons.Filled.Tune,
                statusBadgeText = "CONTEXTO // ${uiState.activeProfile.displayName.uppercase(Locale.ROOT)}",
                accentColor = activeAccent,
                secondaryBadgeText = "REPORTE A4 + SHA-256",
                secondaryBadgeColor = MaterialTheme.colorScheme.onSurfaceVariant
            )

            OutlinedButton(
                onClick = onReplayStartGuide,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("auditoria_replay_guide_button")
            ) {
                Text("Ver guía de inicio")
            }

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
                            modifier = Modifier.testTag("auditoria_dismiss_message_button")
                        ) {
                            Text("OK")
                        }
                    }
                }
            }

            ProfileSelectorCard(
                activeProfile = uiState.activeProfile,
                isProfileLoading = uiState.isProfileLoading,
                onSelectProfile = onSelectProfile
            )

            WhitelistManagerCard(
                isIsolationActive = uiState.activeProfile == SecurityProfile.TOTAL_ISOLATION,
                whitelistInput = uiState.whitelistInput,
                whitelistSearchQuery = uiState.whitelistSearchQuery,
                filteredWhitelist = uiState.filteredWhitelist,
                totalWhitelistCount = uiState.whitelistDomains.size,
                onWhitelistInputChanged = onWhitelistInputChanged,
                onWhitelistSearchChanged = onWhitelistSearchChanged,
                onAddWhitelistDomain = onAddWhitelistDomain,
                onRequestRemoveWhitelistDomain = onRequestRemoveWhitelistDomain
            )

            AuditMetricsAndPdfCard(
                uiState = uiState,
                onExportPdfClick = {
                    val dateStamp = SimpleDateFormat("yyyyMMdd_HHmm", Locale.US)
                        .format(Date())
                    createPdfLauncher.launch("EscudoSoberano_Auditoria_$dateStamp.pdf")
                },
                onSharePdfClick = onSharePdfClick,
                onCopySha256Click = { hash ->
                    clipboardManager.setText(AnnotatedString(hash))
                    onSha256Copied()
                },
                onRequestClearLogs = onRequestClearLogs
            )

            BlockedIncidentsPreviewCard(
                previewBlockedLogs = uiState.previewBlockedLogs
            )
        }
    }

    val pendingWhitelistDomain = uiState.pendingDeleteWhitelistDomain
    if (pendingWhitelistDomain != null) {
        AlertDialog(
            onDismissRequest = onDismissRemoveWhitelistConfirmation,
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            containerColor = MaterialTheme.colorScheme.surface,
            title = {
                Text(
                    text = "Eliminar dominio autorizado",
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.error
                )
            },
            text = {
                Text(
                    text = "¿Quitar \"$pendingWhitelistDomain\" de la Lista Blanca? Si estás en Aislamiento Total, este dominio dejará de resolver de inmediato.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            },
            confirmButton = {
                Button(
                    onClick = onConfirmRemoveWhitelistDomain,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError
                    ),
                    modifier = Modifier.testTag("auditoria_confirm_remove_whitelist_button")
                ) {
                    Text("Eliminar")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = onDismissRemoveWhitelistConfirmation,
                    modifier = Modifier.testTag("auditoria_cancel_remove_whitelist_button")
                ) {
                    Text("Cancelar")
                }
            }
        )
    }

    if (uiState.isClearLogsConfirmationOpen) {
        AlertDialog(
            onDismissRequest = onDismissClearLogsConfirmation,
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            containerColor = MaterialTheme.colorScheme.surface,
            title = {
                Text(
                    text = "Limpiar registros de auditoría",
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.error
                )
            },
            text = {
                Text(
                    text = "¿Eliminar los registros DNS almacenados localmente? Tu lista negra y lista blanca permanecerán intactas.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            },
            confirmButton = {
                Button(
                    onClick = onConfirmClearLogs,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError
                    ),
                    modifier = Modifier.testTag("auditoria_confirm_clear_logs_button")
                ) {
                    Text("Limpiar")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = onDismissClearLogsConfirmation,
                    modifier = Modifier.testTag("auditoria_cancel_clear_logs_button")
                ) {
                    Text("Cancelar")
                }
            }
        )
    }
}

@Composable
private fun ProfileSelectorCard(
    activeProfile: SecurityProfile,
    isProfileLoading: Boolean,
    onSelectProfile: (SecurityProfile) -> Unit
) {
    TacticalSectionCard(title = "PERFILES DE CONTEXTO OPERATIVO") {
        if (isProfileLoading) {
            LinearProgressIndicator(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 8.dp),
                color = MaterialTheme.colorScheme.primary
            )
        }
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            SecurityProfile.entries.forEach { profile ->
                val selected = !isProfileLoading && profile == activeProfile
                val accent = profileAccentColor(profile)
                val icon = when (profile) {
                    SecurityProfile.STANDARD -> Icons.Filled.Lan
                    SecurityProfile.PUBLIC_TRANSIT -> Icons.Filled.WifiProtectedSetup
                    SecurityProfile.TOTAL_ISOLATION -> Icons.Filled.PublicOff
                }

                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !isProfileLoading) { onSelectProfile(profile) }
                        .testTag("auditoria_profile_${profile.codeName.lowercase(Locale.ROOT)}"),
                    shape = MaterialTheme.shapes.small,
                    color = if (selected) accent.copy(alpha = 0.12f) else MaterialTheme.colorScheme.surfaceContainerLowest,
                    border = BorderStroke(
                        width = if (selected) 1.5.dp else 1.dp,
                        color = if (selected) accent else MaterialTheme.colorScheme.outline
                    )
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(IntrinsicSize.Min)
                    ) {
                        // Side active vertical indicator bar
                        Box(
                            modifier = Modifier
                                .width(5.dp)
                                .fillMaxHeight()
                                .background(
                                    if (selected) accent else MaterialTheme.colorScheme.outlineVariant
                                )
                        )

                        Row(
                            modifier = Modifier
                                .weight(1f)
                                .padding(12.dp),
                            verticalAlignment = Alignment.Top,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            RadioButton(
                                selected = selected,
                                enabled = !isProfileLoading,
                                onClick = { onSelectProfile(profile) },
                                colors = RadioButtonDefaults.colors(
                                    selectedColor = accent,
                                    unselectedColor = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Icon(
                                            imageVector = icon,
                                            contentDescription = null,
                                            tint = accent,
                                            modifier = Modifier.size(18.dp)
                                        )
                                        Text(
                                            text = profile.displayName,
                                            style = MaterialTheme.typography.titleMedium,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                    }
                                    if (selected) {
                                        Text(
                                            text = "ACTIVO",
                                            style = EscudoMonoTypography.badgeTiny,
                                            color = accent
                                        )
                                    }
                                }
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = profile.shortDescription,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun WhitelistManagerCard(
    isIsolationActive: Boolean,
    whitelistInput: String,
    whitelistSearchQuery: String,
    filteredWhitelist: List<WhitelistEntity>,
    totalWhitelistCount: Int,
    onWhitelistInputChanged: (String) -> Unit,
    onWhitelistSearchChanged: (String) -> Unit,
    onAddWhitelistDomain: () -> Unit,
    onRequestRemoveWhitelistDomain: (String) -> Unit
) {
    TacticalSectionCard(
        title = "LISTA BLANCA DE CONFIANZA ($totalWhitelistCount)"
    ) {
        if (isIsolationActive) {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 10.dp),
                shape = MaterialTheme.shapes.small,
                color = MaterialTheme.colorScheme.error.copy(alpha = 0.12f),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.65f))
            ) {
                Text(
                    text = "Aislamiento Total activo: únicamente los dominios o subdominios en esta lista resolverán hacia tu DNS configurado.",
                    style = EscudoMonoTypography.logSmall,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(10.dp)
                )
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = whitelistInput,
                onValueChange = onWhitelistInputChanged,
                modifier = Modifier
                    .weight(1f)
                    .testTag("auditoria_whitelist_input"),
                label = { Text("Dominio confiable") },
                placeholder = { Text("ej. cne.gob.ve") },
                singleLine = true,
                textStyle = EscudoMonoTypography.addressMedium
            )
            Button(
                onClick = onAddWhitelistDomain,
                enabled = whitelistInput.isNotBlank(),
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .testTag("auditoria_whitelist_add_button")
            ) {
                Icon(
                    imageVector = Icons.Filled.Add,
                    contentDescription = "Agregar a lista blanca",
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text("Permitir")
            }
        }

        if (totalWhitelistCount > 0) {
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = whitelistSearchQuery,
                onValueChange = onWhitelistSearchChanged,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("auditoria_whitelist_search_input"),
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Filled.Search,
                        contentDescription = null
                    )
                },
                label = { Text("Buscar en Lista Blanca") },
                singleLine = true
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        if (filteredWhitelist.isEmpty()) {
            Text(
                text = if (totalWhitelistCount == 0) {
                    "Lista Blanca vacía. Agrega dominios esenciales antes de activar Aislamiento Total."
                } else {
                    "No hay dominios en la Lista Blanca que coincidan con la búsqueda."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                filteredWhitelist.forEach { entry ->
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = MaterialTheme.shapes.extraSmall,
                        color = MaterialTheme.colorScheme.surfaceContainerLowest,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 10.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.TaskAlt,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(16.dp)
                                )
                                Text(
                                    text = entry.domain,
                                    style = EscudoMonoTypography.addressMedium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            IconButton(
                                onClick = { onRequestRemoveWhitelistDomain(entry.domain) },
                                modifier = Modifier.testTag("auditoria_whitelist_remove_${entry.domain}")
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.DeleteOutline,
                                    contentDescription = "Quitar ${entry.domain} de lista blanca",
                                    tint = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AuditMetricsAndPdfCard(
    uiState: AuditoriaUiState,
    onExportPdfClick: () -> Unit,
    onSharePdfClick: () -> Unit,
    onCopySha256Click: (String) -> Unit,
    onRequestClearLogs: () -> Unit
) {
    TacticalSectionCard(title = "MÉTRICAS DE AUDITORÍA Y REPORTE PDF") {
        TacticalTelemetryRow(
            label = "Consultas DNS analizadas",
            value = uiState.totalAnalyzedQueries.toString(),
            valueColor = MaterialTheme.colorScheme.primary
        )
        TacticalTelemetryRow(
            label = "Amenazas bloqueadas",
            value = uiState.blockedQueriesCount.toString(),
            valueColor = MaterialTheme.colorScheme.error
        )
        TacticalTelemetryRow(
            label = "Consultas permitidas",
            value = uiState.allowedQueriesCount.toString()
        )
        TacticalTelemetryRow(
            label = "Lista negra local",
            value = uiState.blacklistCount.toString()
        )
        TacticalTelemetryRow(
            label = "Alertas heurísticas",
            value = uiState.heuristicEventsCount.toString(),
            valueColor = MaterialTheme.colorScheme.tertiary
        )

        if (uiState.isExportingPdf) {
            Spacer(modifier = Modifier.height(10.dp))
            LinearProgressIndicator(
                modifier = Modifier.fillMaxWidth(),
                color = MaterialTheme.colorScheme.primary
            )
        }

        val generatedHash = uiState.lastGeneratedSha256
        if (!generatedHash.isNullOrEmpty()) {
            Spacer(modifier = Modifier.height(10.dp))
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("auditoria_sha256_seal_card"),
                shape = MaterialTheme.shapes.small,
                color = MaterialTheme.colorScheme.primaryContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.6f))
            ) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                imageVector = Icons.Filled.CheckCircle,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(16.dp)
                            )
                            Text(
                                text = "Huella SHA-256 generada (${uiState.lastGeneratedPageCount} págs.)",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                        TextButton(
                            onClick = { onCopySha256Click(generatedHash) },
                            modifier = Modifier.testTag("auditoria_copy_sha256_button")
                        ) {
                            Icon(
                                imageVector = Icons.Filled.ContentCopy,
                                contentDescription = "Copiar huella SHA-256",
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Copiar hash")
                        }
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = generatedHash,
                        style = EscudoMonoTypography.badgeTiny,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Calculada sobre los bytes finales del archivo .pdf exportado (verificable con sha256sum).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        Button(
            onClick = onExportPdfClick,
            enabled = !uiState.isExportingPdf,
            modifier = Modifier
                .fillMaxWidth()
                .minimumInteractiveComponentSize()
                .testTag("auditoria_export_pdf_button")
        ) {
            Icon(
                imageVector = Icons.Filled.PictureAsPdf,
                contentDescription = null,
                modifier = Modifier.size(20.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(stringResource(R.string.auditoria_export_pdf))
        }

        Spacer(modifier = Modifier.height(8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = onSharePdfClick,
                enabled = !uiState.isExportingPdf,
                modifier = Modifier
                    .weight(1f)
                    .minimumInteractiveComponentSize()
                    .testTag("auditoria_share_pdf_button")
            ) {
                Icon(
                    imageVector = Icons.Filled.Share,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = "Compartir PDF",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            OutlinedButton(
                onClick = onRequestClearLogs,
                enabled = uiState.totalAnalyzedQueries > 0 && !uiState.isExportingPdf,
                modifier = Modifier
                    .weight(1f)
                    .minimumInteractiveComponentSize()
                    .testTag("auditoria_clear_logs_button")
            ) {
                Icon(
                    imageVector = Icons.Filled.DeleteOutline,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                    tint = MaterialTheme.colorScheme.error
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = "Limpiar logs",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun BlockedIncidentsPreviewCard(
    previewBlockedLogs: List<DnsLogEntity>
) {
    val dateFormatter = remember { SimpleDateFormat("dd/MM HH:mm:ss", Locale.US) }

    TacticalSectionCard(title = "ÚLTIMOS ${previewBlockedLogs.size} EVENTOS BLOQUEADOS") {
        if (previewBlockedLogs.isEmpty()) {
            Text(
                text = "Sin bloqueos DNS registrados aún. Cambia de perfil o activa el cortafuegos para auditar eventos.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                previewBlockedLogs.forEachIndexed { idx, log ->
                    if (idx > 0) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = log.domain,
                                style = EscudoMonoTypography.addressMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = SecurityProfile.fromCodeName(log.activeProfile).displayName,
                                style = EscudoMonoTypography.badgeTiny,
                                color = profileAccentColor(SecurityProfile.fromCodeName(log.activeProfile))
                            )
                        }
                        Spacer(modifier = Modifier.height(2.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "${log.threatCategory} • ${log.severity}",
                                style = EscudoMonoTypography.logSmall,
                                color = MaterialTheme.colorScheme.error
                            )
                            Text(
                                text = dateFormatter.format(Date(log.timestampEpochMs)),
                                style = EscudoMonoTypography.logSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun profileAccentColor(profile: SecurityProfile): Color {
    return when (profile) {
        SecurityProfile.STANDARD -> MaterialTheme.colorScheme.primary
        SecurityProfile.PUBLIC_TRANSIT -> MaterialTheme.colorScheme.tertiary
        SecurityProfile.TOTAL_ISOLATION -> MaterialTheme.colorScheme.error
    }
}
