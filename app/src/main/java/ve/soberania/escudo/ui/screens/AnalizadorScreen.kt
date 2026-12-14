package ve.soberania.escudo.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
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
import androidx.compose.material.icons.automirrored.filled.ManageSearch
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import ve.soberania.escudo.R
import ve.soberania.escudo.data.local.SecurityEventEntity
import ve.soberania.escudo.domain.heuristic.AttackVector
import ve.soberania.escudo.domain.heuristic.HeuristicAnalysisResult
import ve.soberania.escudo.domain.heuristic.HeuristicEngine
import ve.soberania.escudo.domain.heuristic.HeuristicFinding
import ve.soberania.escudo.domain.heuristic.RiskLevel
import ve.soberania.escudo.ui.AnalizadorUiState
import ve.soberania.escudo.ui.theme.AmberWarning
import ve.soberania.escudo.ui.theme.CriticalRed
import ve.soberania.escudo.ui.theme.CyberCyan
import ve.soberania.escudo.ui.theme.EscudoMonoTypography
import ve.soberania.escudo.ui.theme.TacticalBorderSubtle
import ve.soberania.escudo.ui.theme.TacticalVoid
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AnalizadorScreen(
    uiState: AnalizadorUiState,
    onInputChanged: (String) -> Unit,
    onPasteText: (String?) -> Unit,
    onClearAll: () -> Unit,
    onAnalyzeClick: () -> Unit,
    onClearHistory: () -> Unit,
    modifier: Modifier = Modifier
) {
    val clipboardManager = LocalClipboardManager.current
    val currentRiskColor = when (uiState.analysisResult?.riskLevel) {
        RiskLevel.CRITICO -> MaterialTheme.colorScheme.error
        RiskLevel.MEDIO -> MaterialTheme.colorScheme.tertiary
        RiskLevel.BAJO, null -> MaterialTheme.colorScheme.primary
    }

    val statusBadge = when (uiState.analysisResult?.riskLevel) {
        RiskLevel.CRITICO -> "AMENAZA CRÍTICA // OFFLINE"
        RiskLevel.MEDIO -> "RIESGO ELEVADO // OFFLINE"
        RiskLevel.BAJO -> "PERFIL LIMPIO // OFFLINE"
        null -> "ESCANER HEURÍSTICO // OFFLINE"
    }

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
                icon = Icons.AutoMirrored.Filled.ManageSearch,
                statusBadgeText = statusBadge,
                accentColor = currentRiskColor
            )

            TacticalSectionCard(title = "INSPECCIÓN OFFLINE DE MENSAJES Y URLS") {
                AnimatedVisibility(visible = uiState.receivedViaShareIntent) {
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 10.dp),
                        shape = MaterialTheme.shapes.small,
                        color = MaterialTheme.colorScheme.tertiaryContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.tertiary.copy(alpha = 0.5f))
                    ) {
                        Text(
                            text = stringResource(R.string.analizador_shared_badge),
                            style = EscudoMonoTypography.badgeTiny,
                            color = MaterialTheme.colorScheme.tertiary,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                        )
                    }
                }

                OutlinedTextField(
                    value = uiState.inputText,
                    onValueChange = onInputChanged,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("analizador_input_field"),
                    label = { Text(stringResource(R.string.analizador_input_label)) },
                    placeholder = { Text(stringResource(R.string.analizador_input_placeholder)) },
                    textStyle = EscudoMonoTypography.addressMedium,
                    minLines = 4,
                    maxLines = 8
                )

                uiState.statusMessage?.let { msg ->
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = msg,
                        style = EscudoMonoTypography.logSmall,
                        color = MaterialTheme.colorScheme.tertiary
                    )
                }

                Spacer(modifier = Modifier.height(12.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            val clipText = clipboardManager.getText()?.text
                            onPasteText(clipText)
                        },
                        modifier = Modifier
                            .weight(1f)
                            .minimumInteractiveComponentSize()
                            .testTag("analizador_paste_button")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.ContentPaste,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.analizador_paste),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    OutlinedButton(
                        onClick = onClearAll,
                        modifier = Modifier
                            .weight(1f)
                            .minimumInteractiveComponentSize()
                            .testTag("analizador_clear_button")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.CleaningServices,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = stringResource(R.string.analizador_clear),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                Button(
                    onClick = onAnalyzeClick,
                    modifier = Modifier
                        .fillMaxWidth()
                        .minimumInteractiveComponentSize()
                        .testTag("analizador_analyze_button"),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.primary,
                        contentColor = MaterialTheme.colorScheme.onPrimary
                    )
                ) {
                    Icon(
                        imageVector = Icons.Filled.Search,
                        contentDescription = null,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(R.string.analizador_analyze),
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }

            val result = uiState.analysisResult
            if (result != null) {
                VerdictCard(
                    result = result,
                    auditLogged = uiState.auditLoggedForCurrentResult
                )
            } else {
                TacticalSectionCard(title = "MOTOR HEURÍSTICO EN ESPERA") {
                    Text(
                        text = stringResource(R.string.analizador_empty_state),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            if (uiState.recentAuditEvents.isNotEmpty()) {
                TacticalSectionCard(title = "REGISTRO LOCAL DE ALERTAS") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Solo nivel de riesgo, puntaje y reglas activadas",
                            style = EscudoMonoTypography.logSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f)
                        )
                        IconButton(
                            onClick = onClearHistory,
                            modifier = Modifier.testTag("analizador_clear_history_button")
                        ) {
                            Icon(
                                imageVector = Icons.Filled.DeleteOutline,
                                contentDescription = stringResource(R.string.analizador_clear_history),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        uiState.recentAuditEvents.forEach { event ->
                            SecurityAuditRow(event = event)
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun VerdictCard(
    result: HeuristicAnalysisResult,
    auditLogged: Boolean
) {
    val riskColor = riskColorFor(result.riskLevel)
    val riskIcon = when (result.riskLevel) {
        RiskLevel.BAJO -> Icons.Filled.CheckCircle
        RiskLevel.MEDIO -> Icons.Filled.WarningAmber
        RiskLevel.CRITICO -> Icons.Filled.ErrorOutline
    }
    val xray = remember(result) { computeTokenXRay(result) }

    TacticalSectionCard(title = "VEREDICTO HEURÍSTICO Y RADIOGRAFÍA DE TOKENS") {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .testTag("analizador_verdict_card"),
            shape = MaterialTheme.shapes.medium,
            color = riskColor.copy(alpha = 0.12f),
            border = BorderStroke(1.dp, riskColor.copy(alpha = 0.55f))
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = riskIcon,
                            contentDescription = result.riskLevel.label,
                            tint = riskColor,
                            modifier = Modifier.size(24.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = result.riskLevel.label,
                            style = MaterialTheme.typography.titleLarge,
                            color = riskColor
                        )
                    }

                    Text(
                        text = "${result.score}/100",
                        style = EscudoMonoTypography.metricLarge,
                        color = riskColor
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))

                SegmentedThreatBarCanvas(score = result.score)

                if (auditLogged) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = stringResource(R.string.analizador_audit_logged),
                        style = EscudoMonoTypography.badgeTiny,
                        color = riskColor
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Structural Token X-Ray
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .testTag("analizador_xray_panel"),
            shape = MaterialTheme.shapes.small,
            color = TacticalVoid,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
        ) {
            Column(modifier = Modifier.padding(12.dp)) {
                Text(
                    text = "RADIOGRAFÍA ESTRUCTURAL DE TOKENS",
                    style = EscudoMonoTypography.badgeTiny,
                    color = MaterialTheme.colorScheme.primary
                )
                Spacer(modifier = Modifier.height(8.dp))
                TacticalTelemetryRow(
                    label = "Protocolo",
                    value = xray.protocolLabel,
                    valueColor = xray.protocolColor
                )
                TacticalTelemetryRow(
                    label = "Host principal",
                    value = xray.primaryHost
                )
                TacticalTelemetryRow(
                    label = "Entropía de Shannon",
                    value = xray.entropyLabel,
                    valueColor = xray.entropyColor
                )
                TacticalTelemetryRow(
                    label = "Detección Punycode / Unicode",
                    value = xray.punycodeLabel,
                    valueColor = xray.punycodeColor
                )
                TacticalTelemetryRow(
                    label = "Urgencia / Smishing",
                    value = xray.urgencyLabel,
                    valueColor = xray.urgencyColor
                )
            }
        }

        if (result.inspectedDomains.isNotEmpty()) {
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = "DOMINIOS EXTRAÍDOS",
                style = EscudoMonoTypography.badgeTiny,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(6.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                result.inspectedDomains.forEach { domain ->
                    Surface(
                        shape = MaterialTheme.shapes.extraSmall,
                        color = MaterialTheme.colorScheme.surfaceContainerLowest,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                    ) {
                        Text(
                            text = domain,
                            style = EscudoMonoTypography.logSmall,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        if (result.findings.isEmpty()) {
            Text(
                text = stringResource(R.string.analizador_clean_verdict),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.primary
            )
        } else {
            Text(
                text = "REGLAS ACTIVADAS (${result.findings.size})",
                style = EscudoMonoTypography.badgeTiny,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(8.dp))
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                result.findings.forEach { finding ->
                    FindingBreakdownCard(finding = finding)
                }
            }
        }
    }
}

@Composable
private fun SegmentedThreatBarCanvas(score: Int) {
    val segments = 20
    val clamped = score.coerceIn(0, 100)
    val litSegments = ((clamped / 100f) * segments).toInt().let { count ->
        if (clamped > 0 && count == 0) 1 else count
    }

    Canvas(
        modifier = Modifier
            .fillMaxWidth()
            .height(18.dp)
    ) {
        val gap = 3.dp.toPx()
        val segW = (size.width - gap * (segments - 1)) / segments
        for (i in 0 until segments) {
            val active = i < litSegments
            val bandColor = when {
                i >= 13 -> CriticalRed
                i >= 6 -> AmberWarning
                else -> CyberCyan
            }
            drawRect(
                color = if (active) bandColor else TacticalBorderSubtle,
                topLeft = Offset(i * (segW + gap), 0f),
                size = Size(segW, size.height)
            )
        }
    }
}

private data class TokenXRaySummary(
    val protocolLabel: String,
    val protocolColor: Color,
    val primaryHost: String,
    val entropyLabel: String,
    val entropyColor: Color,
    val punycodeLabel: String,
    val punycodeColor: Color,
    val urgencyLabel: String,
    val urgencyColor: Color
)

private fun computeTokenXRay(result: HeuristicAnalysisResult): TokenXRaySummary {
    val firstUrl = result.extractedUrls.firstOrNull().orEmpty()
    val (protocolLabel, protocolColor) = when {
        firstUrl.startsWith("https://", ignoreCase = true) -> "HTTPS" to CyberCyan
        firstUrl.startsWith("http://", ignoreCase = true) -> "HTTP (SIN CIFRAR)" to AmberWarning
        result.inspectedDomains.isNotEmpty() -> "DOMINIO DIRECTO" to AmberWarning
        else -> "SIN URL" to CyberCyan
    }

    val primaryHost = result.inspectedDomains.firstOrNull() ?: "NINGUNO"
    val entropyEngine = HeuristicEngine()
    val mainLabel = primaryHost.split('.').firstOrNull { it != "www" && it.isNotEmpty() }.orEmpty()
    val entropyVal = if (mainLabel.isNotEmpty()) {
        entropyEngine.calculateShannonEntropy(mainLabel)
    } else {
        0.0
    }
    val hasHighEntropy = result.findings.any { it.vector == AttackVector.HIGH_SHANNON_ENTROPY }
    val entropyLabel = if (mainLabel.isNotEmpty()) {
        String.format(Locale.US, "%.2f bits/char", entropyVal)
    } else {
        "N/A"
    }
    val entropyColor = if (hasHighEntropy) CriticalRed else CyberCyan

    val hasHomograph = result.findings.any { it.vector == AttackVector.HOMOGRAPH_PUNYCODE }
    val punycodeLabel = if (hasHomograph) "DETECTADO (xn-- / MIXTO)" else "LIMPIO"
    val punycodeColor = if (hasHomograph) CriticalRed else CyberCyan

    val hasUrgency = result.findings.any { it.vector == AttackVector.SPANISH_SOCIAL_ENGINEERING }
    val urgencyLabel = if (hasUrgency) "PATRÓN DETECTADO" else "NO DETECTADA"
    val urgencyColor = if (hasUrgency) AmberWarning else CyberCyan

    return TokenXRaySummary(
        protocolLabel = protocolLabel,
        protocolColor = protocolColor,
        primaryHost = primaryHost,
        entropyLabel = entropyLabel,
        entropyColor = entropyColor,
        punycodeLabel = punycodeLabel,
        punycodeColor = punycodeColor,
        urgencyLabel = urgencyLabel,
        urgencyColor = urgencyColor
    )
}

@Composable
private fun FindingBreakdownCard(finding: HeuristicFinding) {
    val color = riskColorFor(finding.severity)

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surfaceContainerLowest,
        border = BorderStroke(1.dp, color.copy(alpha = 0.4f))
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = finding.vector.displayName.uppercase(Locale.ROOT),
                    style = EscudoMonoTypography.badgeTiny,
                    color = color,
                    modifier = Modifier.weight(1f)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "+${finding.points} PTS",
                    style = EscudoMonoTypography.badgeTiny,
                    color = color
                )
            }

            Spacer(modifier = Modifier.height(4.dp))

            Text(
                text = finding.ruleTitle,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface
            )

            Spacer(modifier = Modifier.height(4.dp))

            Text(
                text = finding.technicalExplanation,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Spacer(modifier = Modifier.height(8.dp))

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.extraSmall,
                color = MaterialTheme.colorScheme.surface
            ) {
                Text(
                    text = "Evidencia: ${finding.matchedEvidence}",
                    style = EscudoMonoTypography.logSmall,
                    color = color,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp)
                )
            }
        }
    }
}

@Composable
private fun SecurityAuditRow(event: SecurityEventEntity) {
    val dateTimeFormatter = remember { SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.US) }
    val timestamp = remember(event.createdAtEpochMs) {
        dateTimeFormatter.format(Date(event.createdAtEpochMs))
    }
    val severityColor = when (event.severity) {
        RiskLevel.CRITICO.name -> MaterialTheme.colorScheme.error
        RiskLevel.MEDIO.name -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.primary
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = event.severity,
                style = EscudoMonoTypography.badgeTiny,
                color = severityColor
            )
            Text(
                text = timestamp,
                style = EscudoMonoTypography.logSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = event.summary,
            style = EscudoMonoTypography.logSmall,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 3,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun riskColorFor(level: RiskLevel): Color = when (level) {
    RiskLevel.BAJO -> MaterialTheme.colorScheme.primary
    RiskLevel.MEDIO -> MaterialTheme.colorScheme.tertiary
    RiskLevel.CRITICO -> MaterialTheme.colorScheme.error
}
