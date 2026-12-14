package ve.soberania.escudo.ui.theme

import android.app.Activity
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat

private val EscudoDarkColorScheme = darkColorScheme(
    primary = CyberCyan,
    onPrimary = OnCyberCyan,
    primaryContainer = CyberCyanContainer,
    onPrimaryContainer = OnCyberCyanContainer,
    secondary = CyberCyanDim,
    onSecondary = OnCyberCyan,
    secondaryContainer = TacticalSurfaceElevated,
    onSecondaryContainer = OnTacticalPrimary,
    tertiary = AmberWarning,
    onTertiary = OnAmberWarning,
    tertiaryContainer = AmberWarningContainer,
    onTertiaryContainer = OnAmberWarningContainer,
    error = CriticalRed,
    onError = OnCriticalRed,
    errorContainer = CriticalRedContainer,
    onErrorContainer = OnCriticalRedContainer,
    background = TacticalVoid,
    onBackground = OnTacticalPrimary,
    surface = TacticalSurface,
    onSurface = OnTacticalPrimary,
    surfaceVariant = TacticalSurfaceElevated,
    onSurfaceVariant = OnTacticalSecondary,
    surfaceContainerLowest = TacticalVoid,
    surfaceContainerLow = TacticalSurface,
    surfaceContainer = TacticalSurface,
    surfaceContainerHigh = TacticalSurfaceElevated,
    surfaceContainerHighest = TacticalSurfaceHighest,
    outline = TacticalBorder,
    outlineVariant = TacticalBorderSubtle
)

val EscudoShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(24.dp)
)

@Composable
fun EscudoSoberanoTheme(
    content: @Composable () -> Unit
) {
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window
            if (window != null) {
                val controller = WindowCompat.getInsetsController(window, view)
                controller.isAppearanceLightStatusBars = false
                controller.isAppearanceLightNavigationBars = false
            }
        }
    }

    MaterialTheme(
        colorScheme = EscudoDarkColorScheme,
        typography = EscudoTypography,
        shapes = EscudoShapes,
        content = content
    )
}
