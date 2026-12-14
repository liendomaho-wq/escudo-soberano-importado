package ve.soberania.escudo.ui.navigation

import androidx.annotation.StringRes
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Policy
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Policy
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.ui.graphics.vector.ImageVector
import kotlinx.serialization.Serializable
import ve.soberania.escudo.R

@Serializable
data object EscudoRoute

@Serializable
data object AnalizadorRoute

@Serializable
data object BovedaRoute

@Serializable
data object PerfilesRoute

data class TacticalNavItem(
    val route: Any,
    @StringRes val labelRes: Int,
    @StringRes val contentDescRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String
)

val TacticalNavItems: List<TacticalNavItem> = listOf(
    TacticalNavItem(
        route = EscudoRoute,
        labelRes = R.string.nav_escudo,
        contentDescRes = R.string.cd_nav_escudo,
        selectedIcon = Icons.Filled.Shield,
        unselectedIcon = Icons.Outlined.Shield,
        testTag = "nav_tab_escudo"
    ),
    TacticalNavItem(
        route = AnalizadorRoute,
        labelRes = R.string.nav_analizador,
        contentDescRes = R.string.cd_nav_analizador,
        selectedIcon = Icons.Filled.Policy,
        unselectedIcon = Icons.Outlined.Policy,
        testTag = "nav_tab_analizador"
    ),
    TacticalNavItem(
        route = BovedaRoute,
        labelRes = R.string.nav_boveda,
        contentDescRes = R.string.cd_nav_boveda,
        selectedIcon = Icons.Filled.Lock,
        unselectedIcon = Icons.Outlined.Lock,
        testTag = "nav_tab_boveda"
    ),
    TacticalNavItem(
        route = PerfilesRoute,
        labelRes = R.string.nav_perfiles,
        contentDescRes = R.string.cd_nav_perfiles,
        selectedIcon = Icons.Filled.Tune,
        unselectedIcon = Icons.Outlined.Tune,
        testTag = "nav_tab_perfiles"
    )
)
