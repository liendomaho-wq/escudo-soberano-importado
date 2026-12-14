package ve.soberania.escudo.ui.theme

import android.app.Activity
import androidx.compose.foundation.shape.CutCornerShape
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
    extraSmall = CutCornerShape(3.dp),
    small = CutCornerShape(topStart = 8.dp, bottomEnd = 8.dp, topEnd = 2.dp, bottomStart = 2.dp),
    medium = CutCornerShape(topStart = 10.dp, bottomEnd = 10.dp, topEnd = 2.dp, bottomStart = 2.dp),
    large = CutCornerShape(topStart = 14.dp, bottomEnd = 14.dp, topEnd = 3.dp, bottomStart = 3.dp),
    extraLarge = CutCornerShape(topStart = 18.dp, bottomEnd = 18.dp, topEnd = 4.dp, bottomStart = 4.dp)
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
