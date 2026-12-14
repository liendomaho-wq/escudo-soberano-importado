package ve.soberania.escudo

import android.app.Application
import ve.soberania.escudo.di.AppContainer
import ve.soberania.escudo.domain.report.AuditPdfGenerator

class EscudoSoberanoApp : Application() {

    val container: AppContainer by lazy {
        AppContainer(this)
    }

    override fun onCreate() {
        super.onCreate()
        AuditPdfGenerator(this).clearCachedReports()
    }
}
