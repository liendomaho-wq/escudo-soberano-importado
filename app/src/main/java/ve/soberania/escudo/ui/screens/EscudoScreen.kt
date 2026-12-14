package ve.soberania.escudo.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import ve.soberania.escudo.R
import ve.soberania.escudo.domain.model.FirewallStatus
import ve.soberania.escudo.domain.model.SystemPosture
import ve.soberania.escudo.ui.theme.EscudoMonoTypography

@Composable
fun EscudoScreen(
    posture: SystemPosture,
    modifier: Modifier = Modifier
) {
    val statusColor = when (posture.firewallStatus) {
        FirewallStatus.ACTIVE -> MaterialTheme.colorScheme.primary
        FirewallStatus.STANDBY -> MaterialTheme.colorScheme.tertiary
        FirewallStatus.REVOKED -> MaterialTheme.colorScheme.error
    }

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
                accentColor = MaterialTheme.colorScheme.primary
            )

            TacticalSectionCard(title = "ESTADO DEL TÚNEL VPN") {
                TacticalTelemetryRow(
                    label = "Estado operativo",
                    value = posture.firewallStatus.name,
                    valueColor = statusColor
                )
                TacticalTelemetryRow(
                    label = "Interfaz virtual TUN",
                    value = "10.66.66.1/32"
                )
                TacticalTelemetryRow(
                    label = "Puerto inspeccionado",
                    value = "UDP/53 (LOCAL)"
                )
                TacticalTelemetryRow(
                    label = "Estado de fase",
                    value = stringResource(R.string.escudo_status_standby),
                    valueColor = MaterialTheme.colorScheme.tertiary
                )
            }

            TacticalSectionCard(title = "POSTURA DE SOBERANÍA") {
                TacticalTelemetryRow(
                    label = "Telemetría externa",
                    value = if (posture.isOfflineVerified) "0 BYTES / BLOQUEADA" else "DESCONOCIDA",
                    valueColor = MaterialTheme.colorScheme.primary
                )
                TacticalTelemetryRow(
                    label = "Eventos auditados en Room",
                    value = posture.auditEventsCount.toString()
                )
                Text(
                    text = "Base arquitectónica preparada para activar el motor local de filtrado DNS en la Fase 2.",
                    style = EscudoMonoTypography.logSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 8.dp)
                )
            }
        }
    }
}
