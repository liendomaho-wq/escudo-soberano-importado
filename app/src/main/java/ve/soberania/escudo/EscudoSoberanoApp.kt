package ve.soberania.escudo

import android.app.Application
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import ve.soberania.escudo.di.AppContainer
import ve.soberania.escudo.domain.report.AuditPdfGenerator

class EscudoSoberanoApp : Application() {

    val container: AppContainer by lazy {
        AppContainer(this)
    }

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        AuditPdfGenerator(this).clearCachedReports()
        container.vaultTempDocumentStore.cleanup()
        appScope.launch {
            runCatching { container.defaultBlocklistSeeder.seedIfNeeded() }
        }
    }
}
