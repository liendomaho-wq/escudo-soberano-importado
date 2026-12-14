package ve.soberania.escudo.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Policy
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import ve.soberania.escudo.R
import ve.soberania.escudo.ui.theme.EscudoMonoTypography

@Composable
fun AnalizadorScreen(
    sharedPayload: String?,
    onClearPayload: () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("screen_analizador"),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Column(
            modifier = Modifier.widthIn(max = 600.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            TacticalScreenHeader(
                moduleTitle = stringResource(R.string.analizador_title),
                moduleSubtitle = stringResource(R.string.analizador_subtitle),
                icon = Icons.Filled.Policy,
                accentColor = MaterialTheme.colorScheme.tertiary
            )

            TacticalSectionCard(title = "RECEPTOR ACTION_SEND (TEXT/PLAIN)") {
                if (sharedPayload != null) {
                    Text(
                        text = stringResource(R.string.analizador_shared_prefix),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.tertiary
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = MaterialTheme.shapes.small,
                        color = MaterialTheme.colorScheme.surfaceContainerLowest,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                    ) {
                        Text(
                            text = sharedPayload,
                            style = EscudoMonoTypography.addressMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                    OutlinedButton(
                        onClick = onClearPayload,
                        modifier = Modifier.testTag("analizador_clear_payload_button")
                    ) {
                        Text("Descartar carga")
                    }
                } else {
                    Text(
                        text = stringResource(R.string.analizador_empty_payload),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            TacticalSectionCard(title = "MOTORES HEURÍSTICOS OFFLINE") {
                TacticalTelemetryRow(
                    label = "Detección IDN / Punycode",
                    value = "LISTO"
                )
                TacticalTelemetryRow(
                    label = "Análisis de entropía URL",
                    value = "LISTO"
                )
                TacticalTelemetryRow(
                    label = "Consultas externas",
                    value = "DESHABILITADAS",
                    valueColor = MaterialTheme.colorScheme.primary
                )
            }
        }
    }
}
