package ve.soberania.escudo.security.vault

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit

class SecureClipboardHelper(context: Context) {

    private val appContext = context.applicationContext
    private val clipboardManager = appContext.getSystemService(ClipboardManager::class.java)

    fun copySensitiveSecret(secret: String) {
        val manager = clipboardManager ?: return
        val clip = ClipData.newPlainText(CLIP_LABEL, secret).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
        }
        manager.setPrimaryClip(clip)
        scheduleUnconditionalClipboardClear()
    }

    private fun scheduleUnconditionalClipboardClear() {
        val clearRequest = OneTimeWorkRequestBuilder<ClipboardClearWorker>()
            .setInitialDelay(CLEAR_DELAY_SECONDS, TimeUnit.SECONDS)
            .build()

        WorkManager.getInstance(appContext).enqueueUniqueWork(
            UNIQUE_CLEAR_WORK_NAME,
            ExistingWorkPolicy.REPLACE,
            clearRequest
        )
    }

    companion object {
        const val UNIQUE_CLEAR_WORK_NAME = "escudo_soberano_clear_clipboard_work"
        const val CLEAR_DELAY_SECONDS = 30L
        private const val CLIP_LABEL = "Escudo Soberano"

        fun clearClipboardUnconditionally(context: Context) {
            val manager = context.applicationContext.getSystemService(ClipboardManager::class.java)
                ?: return
            runCatching {
                manager.setPrimaryClip(ClipData.newPlainText("", ""))
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                runCatching {
                    manager.clearPrimaryClip()
                }
            }
        }
    }
}
