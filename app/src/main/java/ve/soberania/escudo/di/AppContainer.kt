package ve.soberania.escudo.di

import android.content.Context
import androidx.room.Room
import ve.soberania.escudo.data.local.EscudoDatabase
import ve.soberania.escudo.data.repository.OfflineFirewallRepository
import ve.soberania.escudo.data.repository.OfflinePostureRepository
import ve.soberania.escudo.domain.repository.FirewallRepository
import ve.soberania.escudo.domain.repository.PostureRepository
import ve.soberania.escudo.security.DeviceSecurityProbe

class AppContainer(context: Context) {

    private val appContext: Context = context.applicationContext

    val database: EscudoDatabase by lazy {
        Room.databaseBuilder(
            appContext,
            EscudoDatabase::class.java,
            DATABASE_NAME
        )
            .addMigrations(
                EscudoDatabase.MIGRATION_1_2,
                EscudoDatabase.MIGRATION_2_3
            )
            .build()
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

    val firewallRepository: FirewallRepository by lazy {
        OfflineFirewallRepository(
            context = appContext,
            blockedDomainDao = database.blockedDomainDao(),
            dnsLogDao = database.dnsLogDao()
        )
    }

    val heuristicEngine: ve.soberania.escudo.domain.heuristic.HeuristicEngine by lazy {
        ve.soberania.escudo.domain.heuristic.HeuristicEngine()
    }

    val vaultCryptoManager: ve.soberania.escudo.security.vault.VaultCryptoManager by lazy {
        ve.soberania.escudo.security.vault.VaultCryptoManager()
    }

    val secureClipboardHelper: ve.soberania.escudo.security.vault.SecureClipboardHelper by lazy {
        ve.soberania.escudo.security.vault.SecureClipboardHelper(appContext)
    }

    val vaultRepository: ve.soberania.escudo.domain.repository.VaultRepository by lazy {
        ve.soberania.escudo.data.repository.EncryptedVaultRepository(
            context = appContext,
            vaultDao = database.vaultDao(),
            cryptoManager = vaultCryptoManager
        )
    }

    private companion object {
        const val DATABASE_NAME = "escudo_soberano.db"
    }
}
