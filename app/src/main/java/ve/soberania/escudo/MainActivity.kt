package ve.soberania.escudo

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavDestination.Companion.hasRoute
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import ve.soberania.escudo.ui.AnalizadorUiState
import ve.soberania.escudo.ui.AnalizadorViewModel
import ve.soberania.escudo.ui.AuditoriaUiState
import ve.soberania.escudo.ui.AuditoriaViewModel
import ve.soberania.escudo.ui.BovedaUiState
import ve.soberania.escudo.ui.BovedaViewModel
import ve.soberania.escudo.ui.EscudoUiState
import ve.soberania.escudo.ui.EscudoViewModel
import ve.soberania.escudo.ui.MainUiState
import ve.soberania.escudo.ui.MainViewModel
import ve.soberania.escudo.ui.navigation.AnalizadorRoute
import ve.soberania.escudo.ui.navigation.BovedaRoute
import ve.soberania.escudo.ui.navigation.EscudoRoute
import ve.soberania.escudo.ui.navigation.PerfilesRoute
import ve.soberania.escudo.ui.navigation.TacticalNavItems
import ve.soberania.escudo.ui.screens.AnalizadorScreen
import ve.soberania.escudo.ui.screens.AuditoriaScreen
import ve.soberania.escudo.ui.screens.BovedaScreen
import ve.soberania.escudo.ui.screens.EscudoScreen
import ve.soberania.escudo.ui.theme.EscudoSoberanoTheme

class MainActivity : FragmentActivity() {

    private val mainViewModel: MainViewModel by viewModels {
        val appContainer = (application as EscudoSoberanoApp).container
        MainViewModel.Factory(appContainer.postureRepository)
    }

    private val escudoViewModel: EscudoViewModel by viewModels {
        val appContainer = (application as EscudoSoberanoApp).container
        EscudoViewModel.Factory(appContainer.firewallRepository)
    }

    private val analizadorViewModel: AnalizadorViewModel by viewModels {
        val appContainer = (application as EscudoSoberanoApp).container
        AnalizadorViewModel.Factory(
            heuristicEngine = appContainer.heuristicEngine,
            postureRepository = appContainer.postureRepository
        )
    }

    private val bovedaViewModel: BovedaViewModel by viewModels {
        val appContainer = (application as EscudoSoberanoApp).container
        BovedaViewModel.Factory(
            vaultRepository = appContainer.vaultRepository,
            secureClipboardHelper = appContainer.secureClipboardHelper
        )
    }

    private val auditoriaViewModel: AuditoriaViewModel by viewModels {
        val appContainer = (application as EscudoSoberanoApp).container
        AuditoriaViewModel.Factory(
            contextManager = appContainer.contextManager,
            firewallRepository = appContainer.firewallRepository,
            postureRepository = appContainer.postureRepository,
            auditPdfGenerator = appContainer.auditPdfGenerator
        )
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        enableEdgeToEdge()
        if (savedInstanceState == null) {
            handleIncomingIntent(intent)
        }

        setContent {
            EscudoSoberanoTheme {
                val mainUiState by mainViewModel.uiState.collectAsStateWithLifecycle()
                val escudoUiState by escudoViewModel.uiState.collectAsStateWithLifecycle()
                val analizadorUiState by analizadorViewModel.uiState.collectAsStateWithLifecycle()
                val bovedaUiState by bovedaViewModel.uiState.collectAsStateWithLifecycle()
                val auditoriaUiState by auditoriaViewModel.uiState.collectAsStateWithLifecycle()

                EscudoSoberanoShell(
                    mainUiState = mainUiState,
                    escudoUiState = escudoUiState,
                    escudoViewModel = escudoViewModel,
                    analizadorUiState = analizadorUiState,
                    analizadorViewModel = analizadorViewModel,
                    bovedaUiState = bovedaUiState,
                    bovedaViewModel = bovedaViewModel,
                    auditoriaUiState = auditoriaUiState,
                    auditoriaViewModel = auditoriaViewModel,
                    onConsumeShareNavigation = mainViewModel::clearSharedPayload
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        mainViewModel.refreshHardwarePosture()
    }

    override fun onPause() {
        bovedaViewModel.lockVault()
        super.onPause()
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent?.action == Intent.ACTION_SEND &&
            (intent.type == MIME_TEXT_PLAIN || intent.type?.startsWith("text/") == true)
        ) {
            val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
                ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()
            if (!sharedText.isNullOrBlank()) {
                mainViewModel.onSharedTextReceived(sharedText)
                analizadorViewModel.analyzeSharedPayload(sharedText)
            }
        }
    }

    private companion object {
        const val MIME_TEXT_PLAIN = "text/plain"
    }
}

@Composable
fun EscudoSoberanoShell(
    mainUiState: MainUiState,
    escudoUiState: EscudoUiState,
    escudoViewModel: EscudoViewModel,
    analizadorUiState: AnalizadorUiState,
    analizadorViewModel: AnalizadorViewModel,
    bovedaUiState: BovedaUiState,
    bovedaViewModel: BovedaViewModel,
    auditoriaUiState: AuditoriaUiState,
    auditoriaViewModel: AuditoriaViewModel,
    onConsumeShareNavigation: () -> Unit,
    modifier: Modifier = Modifier
) {
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentDestination = backStackEntry?.destination

    LaunchedEffect(mainUiState.sharedPayload) {
        if (mainUiState.sharedPayload != null) {
            navigateToTab(navController, AnalizadorRoute)
            onConsumeShareNavigation()
        }
    }

    BoxWithConstraints(modifier = modifier.fillMaxSize()) {
        val useNavigationRail = maxWidth >= 600.dp

        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = MaterialTheme.colorScheme.background,
            contentWindowInsets = WindowInsets.safeDrawing,
            bottomBar = {
                if (!useNavigationRail) {
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface,
                        tonalElevation = 0.dp
                    ) {
                        TacticalNavItems.forEach { item ->
                            val selected = currentDestination?.hasRoute(item.route::class) == true
                            NavigationBarItem(
                                selected = selected,
                                onClick = { navigateToTab(navController, item.route) },
                                modifier = Modifier.testTag(item.testTag),
                                icon = {
                                    Icon(
                                        imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                                        contentDescription = stringResource(item.contentDescRes)
                                    )
                                },
                                label = {
                                    Text(
                                        text = stringResource(item.labelRes),
                                        style = MaterialTheme.typography.labelMedium
                                    )
                                },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = MaterialTheme.colorScheme.primary,
                                    selectedTextColor = MaterialTheme.colorScheme.primary,
                                    indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (useNavigationRail) {
                    NavigationRail(
                        modifier = Modifier.fillMaxHeight(),
                        containerColor = MaterialTheme.colorScheme.surface
                    ) {
                        TacticalNavItems.forEach { item ->
                            val selected = currentDestination?.hasRoute(item.route::class) == true
                            NavigationRailItem(
                                selected = selected,
                                onClick = { navigateToTab(navController, item.route) },
                                modifier = Modifier.testTag(item.testTag),
                                icon = {
                                    Icon(
                                        imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                                        contentDescription = stringResource(item.contentDescRes)
                                    )
                                },
                                label = {
                                    Text(
                                        text = stringResource(item.labelRes),
                                        style = MaterialTheme.typography.labelMedium
                                    )
                                },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = MaterialTheme.colorScheme.primary,
                                    selectedTextColor = MaterialTheme.colorScheme.primary,
                                    indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            )
                        }
                    }
                }

                NavHost(
                    navController = navController,
                    startDestination = EscudoRoute,
                    modifier = Modifier.fillMaxSize()
                ) {
                    composable<EscudoRoute> {
                        EscudoScreen(
                            uiState = escudoUiState,
                            onDnsInputChanged = escudoViewModel::onDnsInputChanged,
                            onSelectPresetDns = escudoViewModel::selectPresetDns,
                            onApplyUpstreamDns = escudoViewModel::applyUpstreamDns,
                            onManualDomainChanged = escudoViewModel::onManualDomainChanged,
                            onAddManualDomain = escudoViewModel::addManualDomain,
                            onImportHostsUri = escudoViewModel::importHostsFromUri,
                            onExportHostsUri = escudoViewModel::exportHostsToUri,
                            onToggleShowAllLogs = escudoViewModel::setShowAllLogs,
                            onClearLogs = escudoViewModel::clearLogs,
                            onVpnPermissionDenied = escudoViewModel::onVpnPermissionDenied,
                            onDismissBanner = escudoViewModel::dismissStatusBanner
                        )
                    }
                    composable<AnalizadorRoute> {
                        AnalizadorScreen(
                            uiState = analizadorUiState,
                            onInputChanged = analizadorViewModel::onInputChanged,
                            onPasteText = analizadorViewModel::pasteFromClipboard,
                            onClearAll = analizadorViewModel::clearAll,
                            onAnalyzeClick = analizadorViewModel::analyzeCurrentInput,
                            onClearHistory = analizadorViewModel::clearAuditHistory
                        )
                    }
                    composable<BovedaRoute> {
                        BovedaScreen(
                            uiState = bovedaUiState,
                            posture = mainUiState.posture,
                            onBiometricUnlockSuccess = bovedaViewModel::onBiometricUnlockSuccess,
                            onBiometricAuthError = bovedaViewModel::onBiometricAuthError,
                            onLockNow = bovedaViewModel::lockVault,
                            onSelectCategoryFilter = bovedaViewModel::selectCategoryFilter,
                            onToggleRevealSecret = bovedaViewModel::toggleRevealSecret,
                            onCopySecret = bovedaViewModel::copySecretToClipboard,
                            onOpenNewEditor = bovedaViewModel::openNewItemEditor,
                            onOpenEditEditor = bovedaViewModel::openEditItemEditor,
                            onEditorDraftChanged = bovedaViewModel::updateEditorDraft,
                            onDismissEditor = bovedaViewModel::dismissEditor,
                            onSaveSecretItem = bovedaViewModel::saveSecretItem,
                            onDocumentUriPicked = bovedaViewModel::onDocumentUriPicked,
                            onRequestDeleteItem = bovedaViewModel::requestDeleteItem,
                            onConfirmDeleteItem = bovedaViewModel::confirmDeleteItem,
                            onDismissDeleteConfirmation = bovedaViewModel::dismissDeleteConfirmation,
                            onRequestResetInvalidatedVault = bovedaViewModel::requestResetInvalidatedVault,
                            onConfirmResetInvalidatedVault = bovedaViewModel::confirmResetInvalidatedVault,
                            onDismissResetVaultConfirmation = bovedaViewModel::dismissResetVaultConfirmation,
                            onDismissMessages = bovedaViewModel::dismissMessages
                        )
                    }
                    composable<PerfilesRoute> {
                        AuditoriaScreen(
                            uiState = auditoriaUiState,
                            onSelectProfile = auditoriaViewModel::selectProfile,
                            onWhitelistInputChanged = auditoriaViewModel::onWhitelistInputChanged,
                            onWhitelistSearchChanged = auditoriaViewModel::onWhitelistSearchChanged,
                            onAddWhitelistDomain = auditoriaViewModel::addWhitelistDomain,
                            onRequestRemoveWhitelistDomain = auditoriaViewModel::requestRemoveWhitelistDomain,
                            onConfirmRemoveWhitelistDomain = auditoriaViewModel::confirmRemoveWhitelistDomain,
                            onDismissRemoveWhitelistConfirmation = auditoriaViewModel::dismissRemoveWhitelistConfirmation,
                            onExportPdfToUri = auditoriaViewModel::exportAuditPdfToUri,
                            onSharePdfClick = auditoriaViewModel::prepareShareableAuditPdf,
                            onConsumeSharePdf = auditoriaViewModel::consumePendingSharePdf,
                            onSha256Copied = auditoriaViewModel::notifySha256Copied,
                            onRequestClearLogs = auditoriaViewModel::requestClearLogs,
                            onConfirmClearLogs = auditoriaViewModel::confirmClearLogs,
                            onDismissClearLogsConfirmation = auditoriaViewModel::dismissClearLogsConfirmation,
                            onDismissMessages = auditoriaViewModel::dismissMessages
                        )
                    }
                }
            }
        }
    }
}

private fun navigateToTab(navController: NavHostController, route: Any) {
    navController.navigate(route) {
        popUpTo(navController.graph.findStartDestination().id) {
            saveState = true
        }
        launchSingleTop = true
        restoreState = true
    }
}
