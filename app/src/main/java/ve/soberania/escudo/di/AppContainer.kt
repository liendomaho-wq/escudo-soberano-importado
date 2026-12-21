package ve.soberania.escudo.di

import android.content.Context
import androidx.room.Room
import ve.soberania.escudo.data.local.EscudoDatabase
import ve.soberania.escudo.data.local.OnboardingPreferences
import ve.soberania.escudo.data.repository.EncryptedVaultRepository
import ve.soberania.escudo.data.repository.OfflineFirewallRepository
import ve.soberania.escudo.data.repository.OfflinePostureRepository
import ve.soberania.escudo.domain.blocklist.BlocklistIndex
import ve.soberania.escudo.domain.blocklist.DefaultBlocklistSeeder
import ve.soberania.escudo.security.DevicePostureProbe
import ve.soberania.escudo.security.InstalledAppAuditor
import ve.soberania.escudo.security.MalwareSignatureStore
import ve.soberania.escudo.security.PerAppFirewallStore
import ve.soberania.escudo.domain.context.ContextManager
import ve.soberania.escudo.domain.heuristic.HeuristicEngine
import ve.soberania.escudo.security.DnsBypassDetector
import ve.soberania.escudo.security.vault.VaultTempDocumentStore
import ve.soberania.escudo.domain.report.AuditPdfGenerator
import ve.soberania.escudo.domain.repository.FirewallRepository
import ve.soberania.escudo.domain.repository.PostureRepository
import ve.soberania.escudo.domain.repository.VaultRepository
import ve.soberania.escudo.security.DeviceSecurityProbe
import ve.soberania.escudo.security.vault.SecureClipboardHelper
import ve.soberania.escudo.security.vault.VaultCryptoManager

class AppContainer(context: Context) {

    private val appContext: Context = context.applicationContext

    val onboardingPreferences: OnboardingPreferences by lazy {
        OnboardingPreferences(appContext)
    }

    val database: EscudoDatabase by lazy {
        Room.databaseBuilder(
            appContext,
            EscudoDatabase::class.java,
            DATABASE_NAME
        )
            .addMigrations(
                EscudoDatabase.MIGRATION_1_2,
                EscudoDatabase.MIGRATION_2_3,
                EscudoDatabase.MIGRATION_3_4
            )
            .build()
    }

    val blocklistIndex: BlocklistIndex by lazy { BlocklistIndex() }

    val defaultBlocklistSeeder: DefaultBlocklistSeeder by lazy {
        DefaultBlocklistSeeder(
            context = appContext,
            blockedDomainDao = database.blockedDomainDao(),
            index = blocklistIndex
        )
    }

    val malwareSignatureStore: MalwareSignatureStore by lazy {
        MalwareSignatureStore(appContext)
    }

    val perAppFirewallStore: PerAppFirewallStore by lazy {
        PerAppFirewallStore(appContext)
    }

    val installedAppAuditor: InstalledAppAuditor by lazy {
        InstalledAppAuditor(appContext, malwareSignatureStore)
    }

    val devicePostureProbe: DevicePostureProbe by lazy {
        DevicePostureProbe(appContext)
    }

    val dnsBypassDetector: DnsBypassDetector by lazy {
        DnsBypassDetector(appContext)
    }

    val vaultTempDocumentStore: VaultTempDocumentStore by lazy {
        VaultTempDocumentStore(appContext)
    }

    val contextManager: ContextManager by lazy {
        ContextManager(
            context = appContext,
            blockedDomainDao = database.blockedDomainDao(),
            whitelistDao = database.whitelistDao(),
            blocklistIndex = blocklistIndex
        )
    }

    val deviceSecurityProbe: DeviceSecurityProbe by lazy {
        DeviceSecurityProbe(appContext)
    }

    val postureRepository: PostureRepository by lazy {
        OfflinePostureRepository(
            securityProbe = deviceSecurityProbe,
            securityEventDao = database.securityEventDao(),
            contextManager = contextManager
        )
    }

    val firewallRepository: FirewallRepository by lazy {
        OfflineFirewallRepository(
            context = appContext,
            blockedDomainDao = database.blockedDomainDao(),
            dnsLogDao = database.dnsLogDao(),
            defaultBlocklistSeeder = defaultBlocklistSeeder
        )
    }

    val heuristicEngine: HeuristicEngine by lazy {
        HeuristicEngine()
    }

    val vaultCryptoManager: VaultCryptoManager by lazy {
        VaultCryptoManager()
    }

    val secureClipboardHelper: SecureClipboardHelper by lazy {
        SecureClipboardHelper(appContext)
    }

    val vaultRepository: VaultRepository by lazy {
        EncryptedVaultRepository(
            context = appContext,
            vaultDao = database.vaultDao(),
            cryptoManager = vaultCryptoManager,
            tempDocumentStore = vaultTempDocumentStore
        )
    }

    val auditPdfGenerator: AuditPdfGenerator by lazy {
        AuditPdfGenerator(appContext)
    }

    private companion object {
        const val DATABASE_NAME = "escudo_soberano.db"
    }
}
