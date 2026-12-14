package ve.soberania.escudo.di

import android.content.Context
import androidx.room.Room
import ve.soberania.escudo.data.local.EscudoDatabase
import ve.soberania.escudo.data.repository.OfflinePostureRepository
import ve.soberania.escudo.domain.repository.PostureRepository
import ve.soberania.escudo.security.DeviceSecurityProbe

class AppContainer(context: Context) {

    private val appContext: Context = context.applicationContext

    val database: EscudoDatabase by lazy {
        Room.databaseBuilder(
            appContext,
            EscudoDatabase::class.java,
            DATABASE_NAME
        ).build()
    }

    val deviceSecurityProbe: DeviceSecurityProbe by lazy {
        DeviceSecurityProbe(appContext)
    }

    val postureRepository: PostureRepository by lazy {
        OfflinePostureRepository(
            securityProbe = deviceSecurityProbe,
            securityEventDao = database.securityEventDao()
        )
    }

    private companion object {
        const val DATABASE_NAME = "escudo_soberano.db"
    }
}
