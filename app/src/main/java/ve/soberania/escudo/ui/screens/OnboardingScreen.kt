package ve.soberania.escudo.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import ve.soberania.escudo.ui.theme.AmberWarning
import ve.soberania.escudo.ui.theme.CriticalRed
import ve.soberania.escudo.ui.theme.CyberCyan
import ve.soberania.escudo.ui.theme.EscudoMonoTypography
import ve.soberania.escudo.ui.theme.TacticalBorder
import ve.soberania.escudo.ui.theme.TacticalBorderSubtle
import ve.soberania.escudo.ui.theme.TacticalSurface
import ve.soberania.escudo.ui.theme.TacticalVoid
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.sin

private data class OnboardingPageSpec(
    val code: String,
    val title: String,
    val subtitle: String,
    val detailLines: List<String>,
    val accent: Color
)

private val ONBOARDING_PAGES = listOf(
    OnboardingPageSpec(
        code = "MÓDULO 01 // TUN 10.0.0.2/32",
        title = "Soberanía de Red Local",
        subtitle = "Cortafuegos DNS por interfaz virtual dentro de tu propio dispositivo. Las consultas permitidas se resuelven mediante el servidor DNS que tú configuras, sin intermediarios comerciales ni telemetría.",
        detailLines = listOf(
            "Inspección determinista IPv4 / UDP:53 en tiempo real",
            "Respuesta NXDOMAIN instantánea contra rastreadores",
            "Listas negras y blancas editables 100 % offline"
        ),
        accent = CyberCyan
    ),
    OnboardingPageSpec(
        code = "MÓDULO 02 // MOTOR DETERMINISTA",
        title = "Detección Heurística Offline",
        subtitle = "Radiografía estructural instantánea de enlaces y mensajes sospechosos sin realizar ni una sola conexión.",
        detailLines = listOf(
            "Detección de ataques homográficos Unicode y Punycode (xn--)",
            "Entropía de Shannon para dominios generados por algoritmos",
            "Análisis léxico de ingeniería social y smishing en español"
        ),
        accent = AmberWarning
    ),
    OnboardingPageSpec(
        code = "MÓDULO 03 // ANDROID KEYSTORE",
        title = "Bóveda Hardware-Backed",
        subtitle = "Celdas de memoria cifradas con AES-256-GCM en hardware seguro, protegidas por biometría y ventana efímera.",
        detailLines = listOf(
            "Claves no exportables ligadas a biometría / PIN del equipo",
            "FLAG_SECURE permanente contra capturas y vista previa",
            "Autobloqueo inmediato y borrado de portapapeles en 30 s"
        ),
        accent = CyberCyan
    ),
    OnboardingPageSpec(
        code = "MÓDULO 04 // CONTEXTO & SHA-256",
        title = "Perfiles de Contexto y Auditoría",
        subtitle = "Conmutación operativa en vivo y reporte técnico PDF nativo con huella criptográfica verificable.",
        detailLines = listOf(
            "Estándar, Tránsito Público y Aislamiento Total (solo whitelist)",
            "Cierre preventivo (fail-closed) durante arranque en frío",
            "Exportación A4 sin conexión con huella SHA-256 real"
        ),
        accent = CriticalRed
    )
)

@Composable
fun OnboardingScreen(
    isReopenedFromHelp: Boolean,
    onInitializeSystem: () -> Unit,
    onDismissHelp: () -> Unit,
    modifier: Modifier = Modifier
) {
    BackHandler(enabled = isReopenedFromHelp) {
        onDismissHelp()
    }

    val pagerState = rememberPagerState(pageCount = { ONBOARDING_PAGES.size })
    val coroutineScope = rememberCoroutineScope()
    val infiniteTransition = rememberInfiniteTransition(label = "onboarding_telemetry_pulse")
    val pulsePhase by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2800, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "pulse_phase"
    )

    val currentPage = pagerState.currentPage
    val isLastPage = currentPage == ONBOARDING_PAGES.lastIndex

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(TacticalVoid)
            .windowInsetsPadding(WindowInsets.safeDrawing)
            .testTag("screen_onboarding")
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 20.dp, vertical = 14.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            // Top bar with telemetry label + segmented geometric progress + skip/close
            Column(
                modifier = Modifier.widthIn(max = 600.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "GUÍA OPERATIVA // 0${currentPage + 1} DE 0${ONBOARDING_PAGES.size}",
                        style = EscudoMonoTypography.badgeTiny,
                        color = CyberCyan
                    )

                    if (isReopenedFromHelp) {
                        IconButton(
                            onClick = onDismissHelp,
                            modifier = Modifier.testTag("onboarding_close_help_button")
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Close,
                                contentDescription = "Cerrar guía operativa",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    } else if (!isLastPage) {
                        TextButton(
                            onClick = onInitializeSystem,
                            modifier = Modifier.testTag("onboarding_skip_button")
                        ) {
                            Text(
                                text = "Saltar",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    } else {
                        Spacer(modifier = Modifier.height(48.dp))
                    }
                }

                // Segmented geometric progress rail
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ONBOARDING_PAGES.forEachIndexed { idx, spec ->
                        val active = idx == currentPage
                        val completed = idx < currentPage
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .height(4.dp)
                                .background(
                                    when {
                                        active -> spec.accent
                                        completed -> CyberCyan.copy(alpha = 0.5f)
                                        else -> TacticalBorder
                                    }
                                )
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            HorizontalPager(
                state = pagerState,
                modifier = Modifier
                    .weight(1f)
                    .widthIn(max = 600.dp)
                    .fillMaxWidth()
            ) { pageIndex ->
                val spec = ONBOARDING_PAGES[pageIndex]
                val rawOffset = (pagerState.currentPage - pageIndex) +
                    pagerState.currentPageOffsetFraction
                val clampedOffset = rawOffset.coerceIn(-1f, 1f)

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(vertical = 4.dp),
                    verticalArrangement = Arrangement.SpaceBetween
                ) {
                    // Precision Instrumentation Canvas Stage
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .padding(bottom = 16.dp),
                        shape = MaterialTheme.shapes.large,
                        color = TacticalSurface,
                        border = BorderStroke(1.dp, spec.accent.copy(alpha = 0.55f))
                    ) {
                        Box(modifier = Modifier.fillMaxSize()) {
                            Canvas(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(14.dp)
                            ) {
                                drawTelemetryBackdrop()
                                when (pageIndex) {
                                    0 -> drawTunSpectrumCanvas(pulsePhase, spec.accent)
                                    1 -> drawHeuristicXRayCanvas(pulsePhase, spec.accent)
                                    2 -> drawKeystoreMemoryCellCanvas(pulsePhase, spec.accent)
                                    else -> drawProfilesAuditCanvas(pulsePhase, spec.accent)
                                }
                            }

                            Surface(
                                modifier = Modifier
                                    .align(Alignment.TopStart)
                                    .padding(12.dp),
                                shape = MaterialTheme.shapes.extraSmall,
                                color = TacticalVoid.copy(alpha = 0.9f),
                                border = BorderStroke(1.dp, spec.accent.copy(alpha = 0.6f))
                            ) {
                                Text(
                                    text = spec.code,
                                    style = EscudoMonoTypography.badgeTiny,
                                    color = spec.accent,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                )
                            }
                        }
                    }

                    // Parallax Copy Block
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .graphicsLayer {
                                translationX = -clampedOffset * 48f
                                alpha = (1f - abs(clampedOffset) * 0.45f).coerceIn(0f, 1f)
                            },
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = spec.title,
                            style = MaterialTheme.typography.headlineMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = spec.subtitle,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        spec.detailLines.forEach { bullet ->
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(width = 10.dp, height = 3.dp)
                                        .background(spec.accent)
                                )
                                Text(
                                    text = bullet,
                                    style = EscudoMonoTypography.logSmall,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            // Bottom Action Bar
            Row(
                modifier = Modifier
                    .widthIn(max = 600.dp)
                    .fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (currentPage > 0) {
                    OutlinedButton(
                        onClick = {
                            coroutineScope.launch {
                                pagerState.animateScrollToPage(currentPage - 1)
                            }
                        },
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("onboarding_prev_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Página anterior",
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Anterior")
                    }
                }

                if (!isLastPage) {
                    Button(
                        onClick = {
                            coroutineScope.launch {
                                pagerState.animateScrollToPage(currentPage + 1)
                            }
                        },
                        modifier = Modifier
                            .weight(1f)
                            .minimumInteractiveComponentSize()
                            .testTag("onboarding_next_button")
                    ) {
                        Text("Siguiente")
                        Spacer(modifier = Modifier.width(8.dp))
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowForward,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                } else {
                    Button(
                        onClick = {
                            if (isReopenedFromHelp) {
                                onDismissHelp()
                            } else {
                                onInitializeSystem()
                            }
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = CyberCyan,
                            contentColor = TacticalVoid
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .minimumInteractiveComponentSize()
                            .testTag("onboarding_initialize_button")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.PowerSettingsNew,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = if (isReopenedFromHelp) {
                                "Volver a Consola"
                            } else {
                                "Inicializar Sistema"
                            },
                            style = MaterialTheme.typography.labelLarge
                        )
                    }
                }
            }
        }
    }
}

private fun DrawScope.drawTelemetryBackdrop() {
    val cols = 8
    val rows = 6
    val dx = size.width / cols
    val dy = size.height / rows
    for (i in 1 until cols) {
        drawLine(
            color = TacticalBorderSubtle,
            start = Offset(i * dx, 0f),
            end = Offset(i * dx, size.height),
            strokeWidth = 1.dp.toPx()
        )
    }
    for (j in 1 until rows) {
        drawLine(
            color = TacticalBorderSubtle,
            start = Offset(0f, j * dy),
            end = Offset(size.width, j * dy),
            strokeWidth = 1.dp.toPx()
        )
    }
}

private fun DrawScope.drawTunSpectrumCanvas(phase: Float, accent: Color) {
    val barCount = 18
    val gap = 4.dp.toPx()
    val barWidth = (size.width - gap * (barCount - 1)) / barCount
    val baselineY = size.height * 0.78f

    // Horizontal bus line representing TUN 10.0.0.2/32 inspection plane
    drawLine(
        color = accent.copy(alpha = 0.5f),
        start = Offset(0f, baselineY),
        end = Offset(size.width, baselineY),
        strokeWidth = 1.5.dp.toPx(),
        pathEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 8f))
    )

    for (i in 0 until barCount) {
        val wave = (sin((i * 0.55f + phase * 2f * PI).toFloat()) * 0.5f + 0.5f)
        val isDroppedPacket = i % 5 == 2
        val maxBarHeight = size.height * 0.48f
        val barHeight = maxBarHeight * (0.25f + 0.75f * wave)
        val x = i * (barWidth + gap)
        val barColor = if (isDroppedPacket) CriticalRed else accent
        drawRect(
            color = barColor.copy(alpha = if (isDroppedPacket) 0.9f else 0.75f),
            topLeft = Offset(x, baselineY - barHeight - 6.dp.toPx()),
            size = Size(barWidth, barHeight)
        )
        // Below baseline: NXDOMAIN sinkhole pulse
        if (isDroppedPacket) {
            drawRect(
                color = CriticalRed.copy(alpha = 0.45f),
                topLeft = Offset(x, baselineY + 6.dp.toPx()),
                size = Size(barWidth, 14.dp.toPx())
            )
        }
    }

    // Scanning packet cursor
    val sweepX = size.width * phase
    drawLine(
        color = Color.White.copy(alpha = 0.7f),
        start = Offset(sweepX, size.height * 0.15f),
        end = Offset(sweepX, size.height * 0.92f),
        strokeWidth = 2.dp.toPx()
    )
}

private fun DrawScope.drawHeuristicXRayCanvas(phase: Float, accent: Color) {
    val blockCount = 5
    val blockWidth = (size.width - 32.dp.toPx()) / blockCount
    val topY = size.height * 0.34f
    val blockHeight = 28.dp.toPx()
    val scanIndex = ((phase * blockCount).toInt()).coerceIn(0, blockCount - 1)

    for (i in 0 until blockCount) {
        val x = 8.dp.toPx() + i * (blockWidth + 4.dp.toPx())
        val isAnomaly = i == 1 || i == 3
        val color = when {
            isAnomaly -> CriticalRed
            i == scanIndex -> accent
            else -> CyberCyan.copy(alpha = 0.35f)
        }
        drawRect(
            color = color.copy(alpha = 0.18f),
            topLeft = Offset(x, topY),
            size = Size(blockWidth, blockHeight)
        )
        drawRect(
            color = color,
            topLeft = Offset(x, topY),
            size = Size(blockWidth, blockHeight),
            style = Stroke(width = 1.5.dp.toPx())
        )
    }

    // Shannon entropy waveform across bottom band
    val path = Path()
    val waveBaseY = size.height * 0.76f
    val amplitude = size.height * 0.16f
    val steps = 40
    for (s in 0..steps) {
        val t = s / steps.toFloat()
        val x = t * size.width
        val y = waveBaseY - sin((t * 4f + phase) * 2f * PI).toFloat() * amplitude *
            (if (t in 0.25f..0.65f) 1f else 0.4f)
        if (s == 0) path.moveTo(x, y) else path.lineTo(x, y)
    }
    drawPath(
        path = path,
        color = accent,
        style = Stroke(width = 2.dp.toPx())
    )

    // X-ray sweep beam
    val sweepX = size.width * phase
    drawLine(
        color = accent.copy(alpha = 0.85f),
        start = Offset(sweepX, size.height * 0.22f),
        end = Offset(sweepX, size.height * 0.88f),
        strokeWidth = 2.dp.toPx()
    )
}

private fun DrawScope.drawKeystoreMemoryCellCanvas(phase: Float, accent: Color) {
    // 4x2 sealed hardware memory blocks + key-bus traces
    val cols = 4
    val rows = 2
    val pad = 16.dp.toPx()
    val gap = 10.dp.toPx()
    val cellW = (size.width - pad * 2 - gap * (cols - 1)) / cols
    val cellH = (size.height * 0.44f - gap) / rows
    val startY = size.height * 0.24f
    val activeCell = ((phase * (cols * rows)).toInt()) % (cols * rows)

    var idx = 0
    for (r in 0 until rows) {
        for (c in 0 until cols) {
            val x = pad + c * (cellW + gap)
            val y = startY + r * (cellH + gap)
            val isHighlighted = idx == activeCell
            val borderColor = if (isHighlighted) accent else TacticalBorder
            drawRoundRect(
                color = borderColor.copy(alpha = if (isHighlighted) 0.28f else 0.12f),
                topLeft = Offset(x, y),
                size = Size(cellW, cellH),
                cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx())
            )
            drawRoundRect(
                color = borderColor,
                topLeft = Offset(x, y),
                size = Size(cellW, cellH),
                cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx()),
                style = Stroke(width = 1.5.dp.toPx())
            )
            // Internal bit stripe
            drawLine(
                color = borderColor,
                start = Offset(x + 8.dp.toPx(), y + cellH * 0.5f),
                end = Offset(x + cellW - 8.dp.toPx(), y + cellH * 0.5f),
                strokeWidth = 2.dp.toPx()
            )
            idx++
        }
    }

    // Bottom 15s hardware auth decay bar preview
    val barY = size.height * 0.80f
    val barW = size.width - pad * 2
    drawRect(
        color = TacticalBorder,
        topLeft = Offset(pad, barY),
        size = Size(barW, 8.dp.toPx())
    )
    drawRect(
        color = AmberWarning,
        topLeft = Offset(pad, barY),
        size = Size(barW * (1f - phase), 8.dp.toPx())
    )
}

private fun DrawScope.drawProfilesAuditCanvas(phase: Float, accent: Color) {
    val pad = 18.dp.toPx()
    val railColors = listOf(CyberCyan, AmberWarning, CriticalRed)
    val selectedRail = ((phase * 3f).toInt()).coerceIn(0, 2)
    val railHeight = 20.dp.toPx()
    val startY = size.height * 0.25f

    railColors.forEachIndexed { idx, color ->
        val y = startY + idx * (railHeight + 10.dp.toPx())
        val isActive = idx == selectedRail
        val fullW = size.width - pad * 2
        drawRect(
            color = color.copy(alpha = if (isActive) 0.24f else 0.08f),
            topLeft = Offset(pad, y),
            size = Size(fullW, railHeight)
        )
        drawRect(
            color = if (isActive) color else TacticalBorder,
            topLeft = Offset(pad, y),
            size = Size(fullW, railHeight),
            style = Stroke(width = if (isActive) 2.dp.toPx() else 1.dp.toPx())
        )
        // Side active bar indicator
        drawRect(
            color = color,
            topLeft = Offset(pad, y),
            size = Size(6.dp.toPx(), railHeight)
        )
    }

    // SHA-256 hash matrix cells at bottom
    val cells = 16
    val cellGap = 3.dp.toPx()
    val cellW = (size.width - pad * 2 - cellGap * (cells - 1)) / cells
    val hashY = size.height * 0.78f
    for (i in 0 until cells) {
        val lit = ((i + (phase * 16).toInt()) % 3) != 0
        drawRect(
            color = if (lit) accent.copy(alpha = 0.8f) else TacticalBorderSubtle,
            topLeft = Offset(pad + i * (cellW + cellGap), hashY),
            size = Size(cellW, 14.dp.toPx())
        )
    }
}
