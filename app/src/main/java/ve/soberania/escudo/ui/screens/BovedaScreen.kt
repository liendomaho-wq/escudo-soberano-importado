package ve.soberania.escudo.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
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
fun BovedaScreen(
    posture: SystemPosture,
    modifier: Modifier = Modifier
) {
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
                icon = Icons.Filled.Lock,
                accentColor = MaterialTheme.colorScheme.primary
            )

            TacticalSectionCard(title = "CAPACIDADES CRIPTOGRÁFICAS DE HARDWARE") {
                TacticalTelemetryRow(
                    label = "AndroidKeyStore",
                    value = if (posture.isHardwareKeystoreReady) "DISPONIBLE" else "NO DISPONIBLE",
                    valueColor = if (posture.isHardwareKeystoreReady) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.error
                    }
                )
                TacticalTelemetryRow(
                    label = "BiometricStrong (Clase 3)",
                    value = if (posture.isBiometricStrongReady) "CONFIGURADA" else "PENDIENTE EN DISPOSITIVO",
                    valueColor = if (posture.isBiometricStrongReady) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.tertiary
                    }
                )
                TacticalTelemetryRow(
                    label = "Respaldo en la nube",
                    value = "allowBackup=false",
                    valueColor = MaterialTheme.colorScheme.primary
                )
            }
        }
    }
}
