package ve.soberania.escudo.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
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
import androidx.compose.foundation.shape.CircleShape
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import ve.soberania.escudo.ui.theme.AmberWarning
import ve.soberania.escudo.ui.theme.CriticalRed
import ve.soberania.escudo.ui.theme.CyberCyan
import ve.soberania.escudo.ui.theme.TacticalBorder
import ve.soberania.escudo.ui.theme.TacticalSurface
import ve.soberania.escudo.ui.theme.TacticalVoid
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

private data class OnboardingPageSpec(
    val eyebrow: String,
    val title: String,
    val body: String,
    val bullets: List<String>,
    val accent: Color
)

private val ONBOARDING_PAGES = listOf(
    OnboardingPageSpec(
        eyebrow = "Bienvenida",
        title = "Qué descargaste",
        body = "Escudo Soberano es tu centro de ciberdefensa 100 % offline. No pide cuenta, no usa la nube y no te rastrea.",
        bullets = listOf(
            "Todo el análisis ocurre en tu teléfono",
            "Sin anuncios, sin perfiles y sin servidores propios",
            "Pensado para el día a día en Venezuela y LatAm"
        ),
        accent = CyberCyan
    ),
    OnboardingPageSpec(
        eyebrow = "Estafas y phishing",
        title = "Revisa mensajes sospechosos",
        body = "Pega un SMS o WhatsApp, o deja que el escudo 24/7 lea las notificaciones en el teléfono. Detecta CICPC falso, bancos, Farmatodo, Cashea, Patria y enlaces peligrosos.",
        bullets = listOf(
            "Copia y pega, o usa el menú Compartir de Android",
            "El escudo de notificaciones avisa sin guardar el texto",
            "El escáner QR muestra la URL real y nunca la abre sola"
        ),
        accent = AmberWarning
    ),
    OnboardingPageSpec(
        eyebrow = "Protección del teléfono",
        title = "Cortafuegos, Wi-Fi y spyware",
        body = "Bloquea 4.501 dominios de anuncios, rastreadores, malware y estafas. Vigila APKs nuevos, apps fantasma y puede cortar Internet a una app sospechosa.",
        bullets = listOf(
            "Lista profesional de 4.501 dominios por categorías",
            "Escáner antimalware y aviso al instalar un APK de riesgo",
            "Cortafuegos por app e índice de seguridad de 0 a 100"
        ),
        accent = CyberCyan
    ),
    OnboardingPageSpec(
        eyebrow = "Tus secretos",
        title = "Bóveda cifrada y modo pánico",
        body = "Guarda claves y documentos con cifrado del teléfono, huella o PIN. Si algo se pone feo, el modo pánico cierra todo en un toque.",
        bullets = listOf(
            "Cifrado en hardware y bloqueo al salir de la app",
            "Respaldo con contraseña por si cambias de equipo",
            "Modo pánico: Aislamiento Total y bóveda cerrada"
        ),
        accent = CriticalRed
    ),
    OnboardingPageSpec(
        eyebrow = "Listo",
        title = "Ya puedes empezar",
        body = "Activa la protección, revisa un mensaje sospechoso y guarda lo importante en la bóveda. Puedes volver a ver esta guía cuando quieras desde Perfil.",
        bullets = listOf(
            "Toca Activar protección y acepta el aviso de Android",
            "Si Android apaga la app, revisa el ahorro de batería",
            "La guía se puede repetir con Ver guía de inicio"
        ),
        accent = CyberCyan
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
    val infinite = rememberInfiniteTransition(label = "onboarding_live")
    val pulse by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(2400, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "pulse"
    )
    val radar by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(3200, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "radar"
    )

    val currentPage = pagerState.currentPage
    val isLastPage = currentPage == ONBOARDING_PAGES.lastIndex
    val spec = ONBOARDING_PAGES[currentPage]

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
            Row(
                modifier = Modifier
                    .widthIn(max = 600.dp)
                    .fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Guía de inicio · ${currentPage + 1} de ${ONBOARDING_PAGES.size}",
                    style = MaterialTheme.typography.labelLarge,
                    color = spec.accent
                )
                when {
                    isReopenedFromHelp -> {
                        IconButton(
                            onClick = onDismissHelp,
                            modifier = Modifier.testTag("onboarding_close_help_button")
                        ) {
                            Icon(Icons.Filled.Close, contentDescription = "Cerrar guía")
                        }
                    }
                    !isLastPage -> {
                        TextButton(
                            onClick = onInitializeSystem,
                            modifier = Modifier.testTag("onboarding_skip_button")
                        ) {
                            Text("Saltar")
                        }
                    }
                    else -> Spacer(modifier = Modifier.height(48.dp))
                }
            }

            AnimatedPageIndicators(
                pageCount = ONBOARDING_PAGES.size,
                currentPage = currentPage,
                accent = spec.accent
            )

            Spacer(modifier = Modifier.height(16.dp))

            HorizontalPager(
                state = pagerState,
                modifier = Modifier
                    .weight(1f)
                    .widthIn(max = 600.dp)
                    .fillMaxWidth()
            ) { pageIndex ->
                val page = ONBOARDING_PAGES[pageIndex]
                Column(
                    modifier = Modifier.fillMaxSize(),
                    verticalArrangement = Arrangement.SpaceBetween
                ) {
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .padding(bottom = 16.dp),
                        shape = MaterialTheme.shapes.large,
                        color = TacticalSurface,
                        border = BorderStroke(1.dp, page.accent.copy(alpha = 0.55f))
                    ) {
                        Canvas(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(18.dp)
                        ) {
                            when (pageIndex) {
                                0 -> drawPulsingShield(pulse, page.accent)
                                1 -> drawScanShieldCheck(pulse, page.accent)
                                2 -> drawRadarBlock(pulse, radar, page.accent)
                                3 -> drawVaultLock(pulse, page.accent)
                                else -> drawReadySummary(pulse, page.accent)
                            }
                        }
                    }

                    AnimatedContent(
                        targetState = pageIndex,
                        transitionSpec = {
                            (fadeIn(tween(280)) + slideInHorizontally(
                                animationSpec = spring(stiffness = Spring.StiffnessMediumLow)
                            ) { it / 5 }) togetherWith (fadeOut(tween(180)) + slideOutHorizontally { -it / 6 })
                        },
                        label = "onboarding_copy"
                    ) { animatedPage ->
                        val copy = ONBOARDING_PAGES[animatedPage]
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                text = copy.eyebrow.uppercase(),
                                style = MaterialTheme.typography.labelLarge,
                                color = copy.accent
                            )
                            Text(
                                text = copy.title,
                                style = MaterialTheme.typography.headlineMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = copy.body,
                                style = MaterialTheme.typography.bodyLarge,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            copy.bullets.forEach { bullet ->
                                Text(
                                    text = "• $bullet",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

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
                            coroutineScope.launch { pagerState.animateScrollToPage(currentPage - 1) }
                        },
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("onboarding_prev_button")
                    ) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Anterior")
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Anterior")
                    }
                }

                if (!isLastPage) {
                    Button(
                        onClick = {
                            coroutineScope.launch { pagerState.animateScrollToPage(currentPage + 1) }
                        },
                        modifier = Modifier
                            .weight(1f)
                            .minimumInteractiveComponentSize()
                            .testTag("onboarding_next_button")
                    ) {
                        Text("Siguiente")
                        Spacer(modifier = Modifier.width(8.dp))
                        Icon(Icons.AutoMirrored.Filled.ArrowForward, contentDescription = null)
                    }
                } else {
                    Button(
                        onClick = {
                            if (isReopenedFromHelp) onDismissHelp() else onInitializeSystem()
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
                        Icon(Icons.Filled.PowerSettingsNew, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(if (isReopenedFromHelp) "Volver a la app" else "Activar protección")
                    }
                }
            }
        }
    }
}

@Composable
private fun AnimatedPageIndicators(
    pageCount: Int,
    currentPage: Int,
    accent: Color
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally)
    ) {
        repeat(pageCount) { index ->
            val selected = index == currentPage
            val width by animateFloatAsState(
                targetValue = if (selected) 28f else 10f,
                animationSpec = spring(stiffness = Spring.StiffnessMedium),
                label = "indicator_$index"
            )
            Box(
                modifier = Modifier
                    .height(10.dp)
                    .width(width.dp)
                    .background(
                        color = if (selected) accent else TacticalBorder,
                        shape = CircleShape
                    )
            )
        }
    }
}

private fun DrawScope.drawPulsingShield(phase: Float, accent: Color) {
    val cx = size.width / 2f
    val cy = size.height / 2f
    val pulse = 0.86f + 0.14f * sin(phase * 2f * PI).toFloat()
    val radius = size.minDimension * 0.28f * pulse
    drawCircle(accent.copy(alpha = 0.12f), radius * 1.55f, Offset(cx, cy))
    drawCircle(accent.copy(alpha = 0.22f), radius * 1.22f, Offset(cx, cy))
    val shield = Path().apply {
        moveTo(cx, cy - radius)
        lineTo(cx + radius * 0.78f, cy - radius * 0.45f)
        lineTo(cx + radius * 0.62f, cy + radius * 0.35f)
        quadraticTo(cx, cy + radius * 1.05f, cx - radius * 0.62f, cy + radius * 0.35f)
        lineTo(cx - radius * 0.78f, cy - radius * 0.45f)
        close()
    }
    drawPath(shield, accent.copy(alpha = 0.18f))
    drawPath(shield, accent, style = Stroke(width = 5.dp.toPx()))
}

private fun DrawScope.drawScanShieldCheck(phase: Float, accent: Color) {
    drawPulsingShield(phase, accent)
    val scanY = size.height * (0.18f + 0.64f * phase)
    drawLine(
        color = Color.White.copy(alpha = 0.75f),
        start = Offset(size.width * 0.18f, scanY),
        end = Offset(size.width * 0.82f, scanY),
        strokeWidth = 3.dp.toPx(),
        cap = StrokeCap.Round
    )
    val check = Path().apply {
        moveTo(size.width * 0.40f, size.height * 0.52f)
        lineTo(size.width * 0.48f, size.height * 0.62f)
        lineTo(size.width * 0.64f, size.height * 0.40f)
    }
    drawPath(check, accent, style = Stroke(width = 6.dp.toPx(), cap = StrokeCap.Round))
}

private fun DrawScope.drawRadarBlock(phase: Float, radar: Float, accent: Color) {
    val cx = size.width / 2f
    val cy = size.height / 2f
    val maxR = size.minDimension * 0.38f
    repeat(3) { ring ->
        drawCircle(
            color = accent.copy(alpha = 0.18f + ring * 0.08f),
            radius = maxR * (0.45f + ring * 0.25f),
            center = Offset(cx, cy),
            style = Stroke(width = 2.dp.toPx())
        )
    }
    rotate(radar, Offset(cx, cy)) {
        drawLine(
            color = accent,
            start = Offset(cx, cy),
            end = Offset(cx, cy - maxR),
            strokeWidth = 3.dp.toPx(),
            cap = StrokeCap.Round
        )
    }
    val blocked = ((phase * 6).toInt() % 6)
    repeat(6) { i ->
        val angle = (i / 6f) * 2f * PI.toFloat()
        val r = maxR * 0.72f
        val point = Offset(cx + cos(angle) * r, cy + sin(angle) * r)
        drawCircle(
            color = if (i == blocked) CriticalRed else accent.copy(alpha = 0.7f),
            radius = if (i == blocked) 10.dp.toPx() else 6.dp.toPx(),
            center = point
        )
    }
}

private fun DrawScope.drawVaultLock(phase: Float, accent: Color) {
    val cx = size.width / 2f
    val cy = size.height / 2f
    val w = size.minDimension * 0.42f
    val h = size.minDimension * 0.34f
    val bounce = 6.dp.toPx() * sin(phase * 2f * PI).toFloat()
    drawRoundRect(
        color = accent.copy(alpha = 0.16f),
        topLeft = Offset(cx - w / 2f, cy - h / 2f + 18.dp.toPx()),
        size = Size(w, h),
        cornerRadius = androidx.compose.ui.geometry.CornerRadius(18.dp.toPx(), 18.dp.toPx())
    )
    drawRoundRect(
        color = accent,
        topLeft = Offset(cx - w / 2f, cy - h / 2f + 18.dp.toPx()),
        size = Size(w, h),
        cornerRadius = androidx.compose.ui.geometry.CornerRadius(18.dp.toPx(), 18.dp.toPx()),
        style = Stroke(width = 5.dp.toPx())
    )
    drawArc(
        color = accent,
        startAngle = 200f,
        sweepAngle = 140f,
        useCenter = false,
        topLeft = Offset(cx - w * 0.28f, cy - h * 0.72f + bounce),
        size = Size(w * 0.56f, h * 0.7f),
        style = Stroke(width = 6.dp.toPx(), cap = StrokeCap.Round)
    )
    drawCircle(accent, 8.dp.toPx(), Offset(cx, cy + 18.dp.toPx()))
}

private fun DrawScope.drawReadySummary(phase: Float, accent: Color) {
    drawPulsingShield(phase, accent)
    val labels = 4
    repeat(labels) { i ->
        val y = size.height * (0.18f + i * 0.16f)
        val lit = ((phase * labels).toInt() % labels) == i
        drawRoundRect(
            color = if (lit) accent else accent.copy(alpha = 0.25f),
            topLeft = Offset(size.width * 0.12f, y),
            size = Size(size.width * 0.18f, 10.dp.toPx()),
            cornerRadius = androidx.compose.ui.geometry.CornerRadius(6.dp.toPx(), 6.dp.toPx())
        )
    }
}
