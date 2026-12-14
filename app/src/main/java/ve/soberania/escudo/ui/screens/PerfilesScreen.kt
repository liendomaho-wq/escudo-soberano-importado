package ve.soberania.escudo.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import ve.soberania.escudo.R
import ve.soberania.escudo.domain.model.SystemPosture

@Composable
fun PerfilesScreen(
    posture: SystemPosture,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("screen_perfiles"),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Column(
            modifier = Modifier.widthIn(max = 600.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            TacticalScreenHeader(
                moduleTitle = stringResource(R.string.perfiles_title),
                moduleSubtitle = stringResource(R.string.perfiles_subtitle),
                icon = Icons.Filled.Tune,
                accentColor = MaterialTheme.colorScheme.primary
            )

            TacticalSectionCard(title = "PERFIL ACTIVO Y ENDURECIMIENTO") {
                TacticalTelemetryRow(
                    label = "Perfil en vigor",
                    value = posture.activeProfileName,
                    valueColor = MaterialTheme.colorScheme.primary
                )
                TacticalTelemetryRow(
                    label = "Tráfico HTTP plano",
                    value = "usesCleartextTraffic=false",
                    valueColor = MaterialTheme.colorScheme.primary
                )
                TacticalTelemetryRow(
                    label = "SDKs de rastreo",
                    value = "0 INSTALADOS",
                    valueColor = MaterialTheme.colorScheme.primary
                )
                TacticalTelemetryRow(
                    label = "Inyección de dependencias",
                    value = "AppContainer (Manual)"
                )
            }
        }
    }
}
