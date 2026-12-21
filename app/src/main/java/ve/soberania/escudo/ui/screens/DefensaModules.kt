package ve.soberania.escudo.ui.screens

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import ve.soberania.escudo.domain.audit.AppRiskScore
import ve.soberania.escudo.domain.blocklist.BlocklistCategory
import ve.soberania.escudo.domain.integrity.FileIntegrityResult
import ve.soberania.escudo.domain.posture.SecurityIndexResult
import ve.soberania.escudo.ui.theme.AmberWarning
import ve.soberania.escudo.ui.theme.CriticalRed
import ve.soberania.escudo.ui.theme.CyberCyan
import ve.soberania.escudo.ui.theme.EscudoMonoTypography

@Composable
fun SecurityIndexCard(
    result: SecurityIndexResult?,
    onRefresh: () -> Unit
) {
    TacticalSectionCard(title = "ÍNDICE DE SEGURIDAD") {
        val score = result?.score ?: 0
        val color = when {
            score >= 85 -> CyberCyan
            score >= 65 -> AmberWarning
            else -> CriticalRed
        }
        Text(
            text = "$score / 100 · ${result?.label ?: "Sin calcular"}",
            style = MaterialTheme.typography.headlineSmall,
            color = color,
            modifier = Modifier.testTag("escudo_security_index")
        )
        Spacer(modifier = Modifier.height(8.dp))
        result?.items?.forEach { item ->
            Text(
                text = "${if (item.ok) "OK" else "Revisar"} · ${item.title}",
                style = MaterialTheme.typography.bodyMedium,
                color = if (item.ok) MaterialTheme.colorScheme.primary else AmberWarning
            )
            if (!item.ok) {
                Text(
                    text = item.fixHint,
                    style = EscudoMonoTypography.logSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedButton(onClick = onRefresh, modifier = Modifier.fillMaxWidth()) {
            Text("Actualizar índice")
        }
    }
}

@Composable
fun PanicModeCard(onPanic: () -> Unit) {
    TacticalSectionCard(title = "MODO PÁNICO") {
        Text(
            text = "Si sospechas un ataque, activa Aislamiento Total y bloquea la bóveda al instante.",
            style = MaterialTheme.typography.bodyMedium
        )
        Spacer(modifier = Modifier.height(8.dp))
        Button(
            onClick = onPanic,
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.error,
                contentColor = MaterialTheme.colorScheme.onError
            ),
            modifier = Modifier
                .fillMaxWidth()
                .testTag("escudo_panic_button")
        ) {
            Text("Activar modo pánico")
        }
    }
}

@Composable
fun BlocklistCategoryCard(
    enabled: Map<BlocklistCategory, Boolean>,
    counts: Map<BlocklistCategory, Int>,
    onToggle: (BlocklistCategory, Boolean) -> Unit
) {
    TacticalSectionCard(title = "LISTA NEGRA POR CATEGORÍAS") {
        BlocklistCategory.entries.forEach { category ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(category.displayName, style = MaterialTheme.typography.bodyMedium)
                    Text(
                        text = "${counts[category] ?: 0} dominios",
                        style = EscudoMonoTypography.logSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = enabled[category] ?: true,
                    onCheckedChange = { onToggle(category, it) },
                    modifier = Modifier.testTag("escudo_category_${category.name.lowercase()}")
                )
            }
        }
    }
}

@Composable
fun AppAuditorCard(
    apps: List<AppRiskScore>,
    onScan: () -> Unit
) {
    val context = LocalContext.current
    TacticalSectionCard(title = "AUDITOR DE APPS Y SPYWARE") {
        Text(
            text = "Escáner antimalware 100 % offline: apps fantasma sin icono, firmas SHA-256 locales y combinaciones de troyanos bancarios, OTP y stalkerware.",
            style = MaterialTheme.typography.bodyMedium
        )
        Spacer(modifier = Modifier.height(8.dp))
        Button(
            onClick = onScan,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("escudo_scan_apps_button")
        ) {
            Text("Escanear apps instaladas")
        }
        apps.take(12).forEach { app ->
            Spacer(modifier = Modifier.height(8.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                shape = MaterialTheme.shapes.small
            ) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Text("${app.appLabel} · ${app.score}/100 · ${app.riskLabel}")
                    app.findings.forEach { finding ->
                        Text(
                            text = finding.explanation,
                            style = EscudoMonoTypography.logSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                    data = Uri.fromParts("package", app.packageName, null)
                                }
                                context.startActivity(intent)
                            }
                        ) {
                            Text("Ver permisos")
                        }
                        Button(
                            onClick = {
                                val intent = Intent(Intent.ACTION_DELETE).apply {
                                    data = Uri.fromParts("package", app.packageName, null)
                                }
                                context.startActivity(intent)
                            }
                        ) {
                            Text("Desinstalar")
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun FileIntegrityCard(
    expectedHash: String,
    result: FileIntegrityResult?,
    onExpectedHashChanged: (String) -> Unit,
    onFilePicked: (Uri) -> Unit
) {
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) onFilePicked(uri)
    }
    TacticalSectionCard(title = "VERIFICADOR SHA-256 DE ARCHIVOS") {
        Text(
            text = "Elige un APK o archivo descargado. El hash se calcula en el teléfono, sin subirlo a ningún servidor.",
            style = MaterialTheme.typography.bodyMedium
        )
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedTextField(
            value = expectedHash,
            onValueChange = onExpectedHashChanged,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("escudo_expected_hash_input"),
            label = { Text("Hash esperado (opcional)") },
            singleLine = true
        )
        Spacer(modifier = Modifier.height(8.dp))
        Button(
            onClick = { picker.launch(arrayOf("*/*")) },
            modifier = Modifier
                .fillMaxWidth()
                .testTag("escudo_pick_file_button")
        ) {
            Text("Elegir archivo o APK")
        }
        result?.let {
            Spacer(modifier = Modifier.height(8.dp))
            Text("SHA-256: ${it.sha256Hex}", style = EscudoMonoTypography.logSmall)
            when (it.matchesExpected) {
                true -> Text("Coincide con el hash esperado.", color = CyberCyan)
                false -> Text("No coincide: el archivo pudo ser alterado.", color = CriticalRed)
                null -> Text("Sin hash esperado para comparar.")
            }
        }
    }
}
