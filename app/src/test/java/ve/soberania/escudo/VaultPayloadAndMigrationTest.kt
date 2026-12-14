package ve.soberania.escudo

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import ve.soberania.escudo.data.local.EscudoDatabase
import ve.soberania.escudo.data.local.VaultItemEntity
import ve.soberania.escudo.domain.model.VaultCategory
import ve.soberania.escudo.security.vault.VaultPayloadSerializer

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class VaultPayloadAndMigrationTest {

    @Test
    fun serializeDeserializeAndVerifySha256Integrity() {
        val raw = VaultPayloadSerializer.serializeTextPayload(
            title = "Llave GPG Principal",
            secondaryLabel = "operador@soberania.ve",
            secretContent = "S3cr3t-Passphrase-9942!"
        )

        val decoded = VaultPayloadSerializer.deserializeAndVerify(raw, isDocument = false)
        assertEquals("Llave GPG Principal", decoded.title)
        assertEquals("operador@soberania.ve", decoded.secondaryLabel)
        assertEquals("S3cr3t-Passphrase-9942!", decoded.secretContent)
        assertEquals(64, decoded.sha256Hex.length)

        VaultPayloadSerializer.wipeBytes(raw)
        assertTrue(raw.all { it == 0.toByte() })
    }

    @Test(expected = IllegalStateException::class)
    fun tamperedPayloadFailsIntegrityVerification() {
        val raw = VaultPayloadSerializer.serializeTextPayload(
            title = "Cuenta",
            secondaryLabel = "usuario",
            secretContent = "ClaveOriginal123"
        )
        val tampered = String(raw, Charsets.UTF_8)
            .replace("ClaveOriginal123", "ClaveAlterada999")
            .toByteArray(Charsets.UTF_8)

        VaultPayloadSerializer.deserializeAndVerify(tampered, isDocument = false)
    }

    @Test(expected = IllegalArgumentException::class)
    fun documentAbove512KbIsRejected() {
        val oversized = ByteArray(VaultPayloadSerializer.MAX_DOCUMENT_BYTES + 1) { 0x41 }
        VaultPayloadSerializer.serializeDocumentPayload(
            title = "grande.bin",
            mimeType = "application/octet-stream",
            fileName = "grande.bin",
            documentBytes = oversized
        )
    }

    @Test
    fun migration2To3PreservesExistingDataAndValidatesVaultSchema() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val dbName = "test_migration_2_3.db"
        context.deleteDatabase(dbName)

        // Create a version 2 database with existing tables and rows
        val v2Helper = object : SQLiteOpenHelper(context, dbName, null, 2) {
            override fun onCreate(db: SQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `security_events` (" +
                        "`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                        "`module` TEXT NOT NULL, " +
                        "`summary` TEXT NOT NULL, " +
                        "`severity` TEXT NOT NULL, " +
                        "`createdAtEpochMs` INTEGER NOT NULL)"
                )
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `blocked_domains` (" +
                        "`domain` TEXT NOT NULL, " +
                        "`source` TEXT NOT NULL, " +
                        "`addedAtEpochMs` INTEGER NOT NULL, " +
                        "PRIMARY KEY(`domain`))"
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS `index_blocked_domains_domain` " +
                        "ON `blocked_domains` (`domain`)"
                )
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `dns_logs` (" +
                        "`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                        "`domain` TEXT NOT NULL, " +
                        "`queryType` TEXT NOT NULL, " +
                        "`action` TEXT NOT NULL, " +
                        "`upstreamDns` TEXT NOT NULL, " +
                        "`timestampEpochMs` INTEGER NOT NULL)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_dns_logs_timestampEpochMs` " +
                        "ON `dns_logs` (`timestampEpochMs`)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_dns_logs_action` " +
                        "ON `dns_logs` (`action`)"
                )
                db.execSQL(
                    "INSERT INTO `blocked_domains` (`domain`, `source`, `addedAtEpochMs`) " +
                        "VALUES ('tracker.evil.com', 'MANUAL', 1700000000000)"
                )
            }

            override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
        }
        v2Helper.writableDatabase.close()
        v2Helper.close()

        val roomDb = Room.databaseBuilder(context, EscudoDatabase::class.java, dbName)
            .addMigrations(
                EscudoDatabase.MIGRATION_1_2,
                EscudoDatabase.MIGRATION_2_3,
                EscudoDatabase.MIGRATION_3_4
            )
            .allowMainThreadQueries()
            .build()

        try {
            // Verify existing v2 data survived migration
            assertTrue(roomDb.blockedDomainDao().isDomainBlocked("tracker.evil.com"))
            assertFalse(roomDb.blockedDomainDao().isDomainBlocked("clean.org"))

            // Verify new v3 vault_items table schema works cleanly
            val insertedId = roomDb.vaultDao().upsert(
                VaultItemEntity(
                    category = VaultCategory.CREDENCIAL.name,
                    encryptedPayload = byteArrayOf(1, 2, 3, 4),
                    iv = ByteArray(12) { 7 }
                )
            )
            val loaded = roomDb.vaultDao().getById(insertedId)
            assertEquals(VaultCategory.CREDENCIAL.name, loaded?.category)
            assertEquals(12, loaded?.iv?.size)
        } finally {
            roomDb.close()
            context.deleteDatabase(dbName)
        }
    }
}
