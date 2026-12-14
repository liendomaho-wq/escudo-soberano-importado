package ve.soberania.escudo.ui.screens

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.UploadFile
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
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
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
import ve.soberania.escudo.ui.theme.EscudoMonoTypography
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
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val isActive = uiState.firewallStatus == FirewallStatus.ACTIVE

    val statusColor = when (uiState.firewallStatus) {
        FirewallStatus.ACTIVE -> MaterialTheme.colorScheme.primary
        FirewallStatus.STANDBY -> MaterialTheme.colorScheme.tertiary
        FirewallStatus.REVOKED -> MaterialTheme.colorScheme.error
    }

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
            TacticalScreenHeader(
                moduleTitle = stringResource(R.string.escudo_title),
                moduleSubtitle = stringResource(R.string.escudo_subtitle),
                icon = Icons.Filled.Shield,
                accentColor = statusColor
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

            TacticalSectionCard(title = "CONTROL DEL CORTAFUEGOS VPN") {
                TacticalTelemetryRow(
                    label = "Estado operativo",
                    value = uiState.firewallStatus.name,
                    valueColor = statusColor
                )
                TacticalTelemetryRow(
                    label = "Interfaz virtual TUN",
                    value = "10.0.0.2/32"
                )
                TacticalTelemetryRow(
                    label = "DNS saliente activo",
                    value = "${uiState.activeUpstreamDns}:53",
                    valueColor = MaterialTheme.colorScheme.primary
                )

                Spacer(modifier = Modifier.height(12.dp))

                Button(
                    onClick = {
                        if (isActive) {
                            stopFirewallService(context)
                        } else {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                                ContextCompat.checkSelfPermission(
                                    context,
                                    Manifest.permission.POST_NOTIFICATIONS
                                ) != PackageManager.PERMISSION_GRANTED
                            ) {
                                notificationPermissionLauncher.launch(
                                    Manifest.permission.POST_NOTIFICATIONS
                                )
                            } else {
                                val prepareIntent = VpnService.prepare(context)
                                if (prepareIntent != null) {
                                    vpnPrepareLauncher.launch(prepareIntent)
                                } else {
                                    startFirewallService(context, uiState.activeUpstreamDns)
                                }
                            }
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .minimumInteractiveComponentSize()
                        .testTag("escudo_toggle_vpn_button"),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (isActive) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.primary
                        },
                        contentColor = if (isActive) {
                            MaterialTheme.colorScheme.onError
                        } else {
                            MaterialTheme.colorScheme.onPrimary
                        }
                    )
                ) {
                    Icon(
                        imageVector = if (isActive) Icons.Filled.Stop else Icons.Filled.PlayArrow,
                        contentDescription = null,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(
                            if (isActive) R.string.escudo_deactivate_vpn else R.string.escudo_activate_vpn
                        ),
                        style = MaterialTheme.typography.labelLarge
                    )
                }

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

            TacticalSectionCard(title = "RESOLUTOR DNS SALIENTE (PROTECTED SOCKET)") {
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

            TacticalSectionCard(title = "LISTAS NEGRAS OFFLINE (STORAGE ACCESS FRAMEWORK)") {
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
private fun FirewallMetricTile(
    label: String,
    value: String,
    accent: androidx.compose.ui.graphics.Color,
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
        DnsLogEntity.ACTION_BLOCKED -> "NXDOMAIN" to MaterialTheme.colorScheme.error
        DnsLogEntity.ACTION_ALLOWED -> "OK" to MaterialTheme.colorScheme.primary
        else -> "TIMEOUT" to MaterialTheme.colorScheme.tertiary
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
