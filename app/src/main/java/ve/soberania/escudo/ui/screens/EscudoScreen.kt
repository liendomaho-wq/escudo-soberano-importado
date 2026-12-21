package ve.soberania.escudo.ui.screens

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.Button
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
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import ve.soberania.escudo.R
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.domain.model.FirewallStatus
import ve.soberania.escudo.service.VpnFirewallService
import ve.soberania.escudo.ui.EscudoUiState
import ve.soberania.escudo.ui.theme.AmberWarning
import ve.soberania.escudo.ui.theme.CriticalRed
import ve.soberania.escudo.ui.theme.CyberCyan
import ve.soberania.escudo.ui.theme.EscudoMonoTypography
import ve.soberania.escudo.ui.theme.TacticalBorderSubtle
import ve.soberania.escudo.ui.theme.TacticalVoid
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val DNS_PRESETS = listOf(
    "9.9.9.9" to "Quad9",
    "1.1.1.1" to "Cloudflare",
    "94.140.14.14" to "AdGuard"
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EscudoScreen(
    uiState: EscudoUiState,
    onDnsInputChanged: (String) -> Unit,
    onSelectPresetDns: (String) -> Unit,
    onApplyUpstreamDns: () -> Unit,
    onManualDomainChanged: (String) -> Unit,
    onAddManualDomain: () -> Unit,
    onImportHostsUri: (android.net.Uri) -> Unit,
    onExportHostsUri: (android.net.Uri) -> Unit,
    onToggleShowAllLogs: (Boolean) -> Unit,
    onClearLogs: () -> Unit,
    onVpnPermissionDenied: () -> Unit,
    onDismissBanner: () -> Unit,
    onRefreshSecurityIndex: () -> Unit = {},
    onActivatePanic: () -> Unit = {},
    onToggleCategory: (ve.soberania.escudo.domain.blocklist.BlocklistCategory, Boolean) -> Unit = { _, _ -> },
    onScanApps: () -> Unit = {},
    onExpectedHashChanged: (String) -> Unit = {},
    onVerifyFile: (android.net.Uri) -> Unit = {},
    onImportSignatures: (android.net.Uri) -> Unit = {},
    onQrPayloadChanged: (String) -> Unit = {},
    onEvaluateQr: () -> Unit = {},
    onQrScanned: (String) -> Unit = {},
    onFirewallQueryChanged: (String) -> Unit = {},
    onLoadFirewallApps: () -> Unit = {},
    onToggleAppInternet: (String, Boolean) -> Unit = { _, _ -> },
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val isActive = uiState.firewallStatus == FirewallStatus.ACTIVE
    val hasNetwork = rememberLiveNetworkStatus(context)

    val statusColor = when (uiState.firewallStatus) {
        FirewallStatus.ACTIVE -> MaterialTheme.colorScheme.primary
        FirewallStatus.STANDBY -> MaterialTheme.colorScheme.tertiary
        FirewallStatus.REVOKED -> MaterialTheme.colorScheme.error
    }

    val tunBadge = if (isActive) {
        "PROTECCIÓN ACTIVA"
    } else {
        "PROTECCIÓN EN ESPERA"
    }
    val networkBadge = if (hasNetwork) "RED ACTIVA" else "SIN RED / MODO AVIÓN"
    val networkColor = if (hasNetwork) CyberCyan else AmberWarning

    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startFirewallService(context, uiState.activeUpstreamDns)
        } else {
            onVpnPermissionDenied()
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ ->
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            vpnPrepareLauncher.launch(prepareIntent)
        } else {
            startFirewallService(context, uiState.activeUpstreamDns)
        }
    }

    val importHostsLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            onImportHostsUri(uri)
        }
    }

    val exportHostsLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        if (uri != null) {
            onExportHostsUri(uri)
        }
    }

    val triggerVpnToggle = {
        if (isActive) {
            stopFirewallService(context)
        } else {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                val prepareIntent = VpnService.prepare(context)
                if (prepareIntent != null) {
                    vpnPrepareLauncher.launch(prepareIntent)
                } else {
                    startFirewallService(context, uiState.activeUpstreamDns)
                }
            }
        }
    }

    val displayedLogs = if (uiState.showAllLogs) uiState.recentAllLogs else uiState.recentBlockedLogs

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("screen_escudo"),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Column(
            modifier = Modifier.widthIn(max = 600.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            SecurityIndexCard(
                result = uiState.securityIndex,
                onRefresh = onRefreshSecurityIndex
            )
            PanicModeCard(onPanic = onActivatePanic)
            BlocklistCategoryCard(
                enabled = uiState.categoryEnabled,
                counts = uiState.categoryCounts,
                onToggle = onToggleCategory
            )
            AppAuditorCard(
                apps = uiState.auditedApps,
                onScan = onScanApps
            )
            SignatureImportCard(
                signatureCount = uiState.signatureCount,
                onImport = onImportSignatures
            )
            NotificationShieldCard()
            SafeQrScannerCard(
                payload = uiState.qrPayload,
                result = uiState.qrResult,
                onPayloadChanged = onQrPayloadChanged,
                onEvaluate = onEvaluateQr,
                onScanned = onQrScanned
            )
            PerAppFirewallCard(
                apps = uiState.firewallApps,
                blocked = uiState.blockedPackages,
                query = uiState.firewallQuery,
                firewallActive = uiState.firewallStatus == FirewallStatus.ACTIVE,
                onQueryChanged = onFirewallQueryChanged,
                onRefresh = onLoadFirewallApps,
                onToggle = onToggleAppInternet
            )
            FileIntegrityCard(
                expectedHash = uiState.expectedHashInput,
                result = uiState.integrityResult,
                onExpectedHashChanged = onExpectedHashChanged,
                onFilePicked = onVerifyFile
            )

            TacticalScreenHeader(
                moduleTitle = stringResource(R.string.escudo_title),
                moduleSubtitle = stringResource(R.string.escudo_subtitle),
                icon = Icons.Filled.GraphicEq,
                statusBadgeText = tunBadge,
                accentColor = statusColor,
                secondaryBadgeText = networkBadge,
                secondaryBadgeColor = networkColor
            )

            AnimatedVisibility(visible = uiState.statusBanner != null) {
                uiState.statusBanner?.let { banner ->
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = MaterialTheme.shapes.small,
                        color = MaterialTheme.colorScheme.primaryContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.5f))
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = banner,
                                style = EscudoMonoTypography.logSmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(
                                onClick = onDismissBanner,
                                modifier = Modifier.testTag("escudo_dismiss_banner_button")
                            ) {
                                Text("OK")
                            }
                        }
                    }
                }
            }

            uiState.dnsBypass?.takeIf { it.shouldWarn }?.let { warning ->
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("escudo_dns_bypass_warning"),
                    shape = MaterialTheme.shapes.small,
                    color = AmberWarning.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, AmberWarning.copy(alpha = 0.7f))
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = warning.title,
                            style = MaterialTheme.typography.titleSmall,
                            color = AmberWarning
                        )
                        Text(
                            text = warning.body,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = warning.guidance,
                            style = EscudoMonoTypography.logSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            if (!uiState.batteryOptimizationIgnored) {
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("escudo_battery_tip"),
                    shape = MaterialTheme.shapes.small,
                    color = CyberCyan.copy(alpha = 0.10f),
                    border = BorderStroke(1.dp, CyberCyan.copy(alpha = 0.5f))
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = "Evita que Android apague la protección",
                            style = MaterialTheme.typography.titleSmall,
                            color = CyberCyan
                        )
                        Text(
                            text = "En Xiaomi, Samsung, Tecno y Motorola, Android puede cerrar la protección en segundo plano para ahorrar batería. Entra en Ajustes → Aplicaciones → Escudo Soberano → Batería y elige “Sin restricciones” o “No optimizar”. En Xiaomi también revisa el inicio automático.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }

            TacticalSectionCard(title = "RESUMEN DE PROTECCIÓN") {
                DnsTrafficSpectrumCanvas(
                    isActive = isActive,
                    blockedCount = uiState.blockedQueriesCount,
                    allowedCount = uiState.allowedQueriesCount,
                    recentLogs = uiState.recentAllLogs
                )

                Spacer(modifier = Modifier.height(12.dp))

                TacticalTelemetryRow(
                    label = "Estado de la protección",
                    value = if (isActive) "ACTIVA" else "EN ESPERA",
                    valueColor = statusColor
                )
                TacticalTelemetryRow(
                    label = "Estado de conectividad",
                    value = networkBadge,
                    valueColor = networkColor
                )
                TacticalTelemetryRow(
                    label = "DNS saliente configurado",
                    value = "${uiState.activeUpstreamDns}:53",
                    valueColor = MaterialTheme.colorScheme.primary
                )

                Spacer(modifier = Modifier.height(12.dp))

                // Industrial Tactical Interlock Switch
                TacticalInterlockSwitch(
                    isActive = isActive,
                    onToggle = triggerVpnToggle
                )

                Spacer(modifier = Modifier.height(14.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FirewallMetricTile(
                        label = "EN LISTA NEGRA",
                        value = uiState.blockedDomainsCount.toString(),
                        accent = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.weight(1f)
                    )
                    FirewallMetricTile(
                        label = "BLOQUEADAS",
                        value = uiState.blockedQueriesCount.toString(),
                        accent = MaterialTheme.colorScheme.error,
                        modifier = Modifier.weight(1f)
                    )
                    FirewallMetricTile(
                        label = "PERMITIDAS",
                        value = uiState.allowedQueriesCount.toString(),
                        accent = MaterialTheme.colorScheme.tertiary,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            TacticalSectionCard(title = "SERVIDOR DNS DE SALIDA") {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    DNS_PRESETS.forEach { (ip, label) ->
                        val selected = uiState.activeUpstreamDns == ip
                        FilterChip(
                            selected = selected,
                            onClick = { onSelectPresetDns(ip) },
                            modifier = Modifier.testTag("escudo_dns_preset_$ip"),
                            label = {
                                Text(
                                    text = "$ip · $label",
                                    style = EscudoMonoTypography.logSmall
                                )
                            },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                                selectedLabelColor = MaterialTheme.colorScheme.primary
                            )
                        )
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = uiState.dnsInput,
                        onValueChange = onDnsInputChanged,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("escudo_dns_input"),
                        label = { Text(stringResource(R.string.escudo_dns_label)) },
                        textStyle = EscudoMonoTypography.addressMedium,
                        singleLine = true,
                        isError = uiState.dnsInputError != null,
                        supportingText = uiState.dnsInputError?.let { err ->
                            { Text(text = err, color = MaterialTheme.colorScheme.error) }
                        },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Uri,
                            imeAction = ImeAction.Done
                        )
                    )

                    OutlinedButton(
                        onClick = onApplyUpstreamDns,
                        modifier = Modifier
                            .padding(top = 8.dp)
                            .minimumInteractiveComponentSize()
                            .testTag("escudo_apply_dns_button")
                    ) {
                        Text(stringResource(R.string.escudo_dns_apply))
                    }
                }
            }

            TacticalSectionCard(title = "LISTA DE SITIOS BLOQUEADOS") {
                if (uiState.isBusy) {
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 10.dp),
                        color = MaterialTheme.colorScheme.primary
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            importHostsLauncher.launch(
                                arrayOf("text/plain", "application/octet-stream", "*/*")
                            )
                        },
                        enabled = !uiState.isBusy,
                        modifier = Modifier
                            .weight(1f)
                            .minimumInteractiveComponentSize()
                            .testTag("escudo_import_hosts_button")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.UploadFile,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.escudo_import_hosts),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    OutlinedButton(
                        onClick = {
                            exportHostsLauncher.launch("escudo_soberano_lista.hosts")
                        },
                        enabled = !uiState.isBusy,
                        modifier = Modifier
                            .weight(1f)
                            .minimumInteractiveComponentSize()
                            .testTag("escudo_export_hosts_button")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Download,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.escudo_export_hosts),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = uiState.manualDomainInput,
                        onValueChange = onManualDomainChanged,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("escudo_manual_domain_input"),
                        label = { Text("Bloquear dominio manual") },
                        placeholder = { Text(stringResource(R.string.escudo_manual_domain_hint)) },
                        textStyle = EscudoMonoTypography.addressMedium,
                        singleLine = true,
                        isError = uiState.manualDomainError != null,
                        supportingText = uiState.manualDomainError?.let { err ->
                            { Text(text = err, color = MaterialTheme.colorScheme.error) }
                        }
                    )

                    Button(
                        onClick = onAddManualDomain,
                        modifier = Modifier
                            .padding(top = 8.dp)
                            .minimumInteractiveComponentSize()
                            .testTag("escudo_add_domain_button")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Add,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(stringResource(R.string.escudo_manual_domain_add))
                    }
                }
            }

            TacticalSectionCard(title = "FEED EN TIEMPO REAL (REGISTRO LOCAL)") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = !uiState.showAllLogs,
                            onClick = { onToggleShowAllLogs(false) },
                            modifier = Modifier.testTag("escudo_filter_blocked"),
                            label = { Text("Bloqueos") }
                        )
                        FilterChip(
                            selected = uiState.showAllLogs,
                            onClick = { onToggleShowAllLogs(true) },
                            modifier = Modifier.testTag("escudo_filter_all"),
                            label = { Text("Todos") }
                        )
                    }

                    IconButton(
                        onClick = onClearLogs,
                        modifier = Modifier.testTag("escudo_clear_logs_button")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.DeleteOutline,
                            contentDescription = "Limpiar registro DNS",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                if (displayedLogs.isEmpty()) {
                    Text(
                        text = stringResource(R.string.escudo_logs_empty),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 8.dp)
                    )
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        displayedLogs.forEach { log ->
                            DnsLogRow(log = log)
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DnsTrafficSpectrumCanvas(
    isActive: Boolean,
    blockedCount: Int,
    allowedCount: Int,
    recentLogs: List<DnsLogEntity>
) {
    // Histograma real: las consultas DNS registradas se agrupan por marca de tiempo en intervalos.
    // Cada barra = consultas reales en su intervalo (rojo = parte bloqueada). Sin tráfico: barras planas.
    val barSamples = remember(recentLogs) {
        val bins = 24
        if (recentLogs.isEmpty()) {
            List(bins) { 0 to 0 }
        } else {
            val minTs = recentLogs.minOf { it.timestampEpochMs }
            val maxTs = recentLogs.maxOf { it.timestampEpochMs }
            val span = (maxTs - minTs).coerceAtLeast(0L) + 1L
            val totals = IntArray(bins)
            val blocked = IntArray(bins)
            recentLogs.forEach { log ->
                val idx = (((log.timestampEpochMs - minTs) * bins) / span).toInt().coerceIn(0, bins - 1)
                totals[idx]++
                if (log.action == DnsLogEntity.ACTION_BLOCKED) {
                    blocked[idx]++
                }
            }
            List(bins) { totals[it] to blocked[it] }
        }
    }
    val maxBinCount = barSamples.maxOf { it.first }.coerceAtLeast(1)

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.small,
        color = TacticalVoid,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (isActive) "TELEMETRÍA DE TRÁFICO DNS LOCAL • ACTIVO" else "TELEMETRÍA DE TRÁFICO DNS LOCAL • STANDBY",
                    style = EscudoMonoTypography.badgeTiny,
                    color = if (isActive) CyberCyan else AmberWarning
                )
                Text(
                    text = "TX:${allowedCount} / DROP:${blockedCount}",
                    style = EscudoMonoTypography.badgeTiny,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Spacer(modifier = Modifier.height(8.dp))

            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(74.dp)
            ) {
                val midY = size.height * 0.72f
                // Reference grid
                drawLine(
                    color = TacticalBorderSubtle,
                    start = Offset(0f, size.height * 0.36f),
                    end = Offset(size.width, size.height * 0.36f),
                    strokeWidth = 1.dp.toPx(),
                    pathEffect = PathEffect.dashPathEffect(floatArrayOf(8f, 6f))
                )
                drawLine(
                    color = if (isActive) CyberCyan.copy(alpha = 0.5f) else AmberWarning.copy(alpha = 0.4f),
                    start = Offset(0f, midY),
                    end = Offset(size.width, midY),
                    strokeWidth = 1.dp.toPx()
                )

                val count = barSamples.size
                val gap = 3.dp.toPx()
                val barW = (size.width - gap * (count - 1)) / count
                barSamples.forEachIndexed { idx, (totalInBin, blockedInBin) ->
                    if (totalInBin > 0) {
                        val x = idx * (barW + gap)
                        val h = (size.height * 0.60f) * (totalInBin.toFloat() / maxBinCount)
                        val top = midY - h - 2.dp.toPx()
                        val blockedH = h * (blockedInBin.toFloat() / totalInBin)
                        val allowedH = h - blockedH
                        val alpha = if (isActive) 0.9f else 0.45f
                        if (allowedH > 0f) {
                            drawRect(
                                color = (if (isActive) CyberCyan else AmberWarning).copy(alpha = alpha),
                                topLeft = Offset(x, top + blockedH),
                                size = Size(barW, allowedH)
                            )
                        }
                        if (blockedH > 0f) {
                            drawRect(
                                color = CriticalRed.copy(alpha = alpha),
                                topLeft = Offset(x, top),
                                size = Size(barW, blockedH)
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = if (recentLogs.isEmpty()) {
                    "Sin tráfico DNS registrado"
                } else {
                    "${recentLogs.size} consultas recientes agrupadas en ${barSamples.size} intervalos"
                },
                style = EscudoMonoTypography.badgeTiny,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun TacticalInterlockSwitch(
    isActive: Boolean,
    onToggle: () -> Unit
) {
    val accent = if (isActive) CriticalRed else CyberCyan
    val containerColor = if (isActive) CriticalRed.copy(alpha = 0.14f) else CyberCyan.copy(alpha = 0.14f)

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .minimumInteractiveComponentSize()
            .clickable(onClick = onToggle)
            .testTag("escudo_toggle_vpn_button"),
        shape = MaterialTheme.shapes.small,
        color = containerColor,
        border = BorderStroke(1.5.dp, accent)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.weight(1f)
            ) {
                Box(
                    modifier = Modifier
                        .size(width = 6.dp, height = 28.dp)
                        .background(accent)
                )
                Column {
                    Text(
                        text = stringResource(
                            if (isActive) R.string.escudo_deactivate_vpn else R.string.escudo_activate_vpn
                        ),
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = if (isActive) {
                            "INTERLOCK CERRADO • TUNELIZACIÓN ACTIVA"
                        } else {
                            "INTERLOCK ABIERTO • PULSA PARA CONMUTAR"
                        },
                        style = EscudoMonoTypography.badgeTiny,
                        color = accent
                    )
                }
            }

            Surface(
                shape = MaterialTheme.shapes.extraSmall,
                color = accent,
                contentColor = TacticalVoid
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.PowerSettingsNew,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Text(
                        text = if (isActive) "OFF" else "ON",
                        style = EscudoMonoTypography.badgeTiny
                    )
                }
            }
        }
    }
}

@Composable
private fun rememberLiveNetworkStatus(context: Context): Boolean {
    var hasNetwork by remember { mutableStateOf(checkCurrentNetwork(context)) }

    DisposableEffect(context) {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (cm == null) {
            return@DisposableEffect onDispose {}
        }
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                hasNetwork = checkCurrentNetwork(context)
            }

            override fun onLost(network: Network) {
                hasNetwork = checkCurrentNetwork(context)
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities
            ) {
                hasNetwork = checkCurrentNetwork(context)
            }
        }
        runCatching { cm.registerDefaultNetworkCallback(callback) }
        onDispose {
            runCatching { cm.unregisterNetworkCallback(callback) }
        }
    }
    return hasNetwork
}

private fun checkCurrentNetwork(context: Context): Boolean {
    val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        ?: return false
    val network = cm.activeNetwork ?: return false
    val caps = cm.getNetworkCapabilities(network) ?: return false
    return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
}

@Composable
private fun FirewallMetricTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier,
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surfaceContainerLowest,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
            horizontalAlignment = Alignment.Start
        ) {
            Text(
                text = label,
                style = EscudoMonoTypography.badgeTiny,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = value,
                style = EscudoMonoTypography.metricLarge,
                color = accent,
                maxLines = 1
            )
        }
    }
}

@Composable
private fun DnsLogRow(log: DnsLogEntity) {
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
    val formattedTime = remember(log.timestampEpochMs) {
        timeFormatter.format(Date(log.timestampEpochMs))
    }

    val (badgeText, badgeColor) = when (log.action) {
        DnsLogEntity.ACTION_BLOCKED -> "BLOQUEADO" to MaterialTheme.colorScheme.error
        DnsLogEntity.ACTION_ALLOWED -> "PERMITIDO" to MaterialTheme.colorScheme.primary
        else -> "SIN RESPUESTA" to MaterialTheme.colorScheme.tertiary
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = log.domain,
                style = EscudoMonoTypography.addressMedium,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = "$formattedTime · ${log.queryType} · ${log.upstreamDns}",
                style = EscudoMonoTypography.logSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        Spacer(modifier = Modifier.width(8.dp))

        Surface(
            shape = MaterialTheme.shapes.extraSmall,
            color = badgeColor.copy(alpha = 0.14f),
            border = BorderStroke(1.dp, badgeColor.copy(alpha = 0.5f))
        ) {
            Text(
                text = badgeText,
                style = EscudoMonoTypography.badgeTiny,
                color = badgeColor,
                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
            )
        }
    }
}

private fun startFirewallService(context: Context, upstreamDns: String) {
    val intent = Intent(context, VpnFirewallService::class.java).apply {
        action = VpnFirewallService.ACTION_START_FIREWALL
        putExtra(VpnFirewallService.EXTRA_UPSTREAM_DNS, upstreamDns)
    }
    ContextCompat.startForegroundService(context, intent)
}

private fun stopFirewallService(context: Context) {
    val intent = Intent(context, VpnFirewallService::class.java).apply {
        action = VpnFirewallService.ACTION_STOP_FIREWALL
    }
    context.startService(intent)
}
