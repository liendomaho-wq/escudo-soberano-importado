package ve.soberania.escudo.security.vault

import android.content.Context
import androidx.work.Worker
import androidx.work.WorkerParameters

class ClipboardClearWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : Worker(appContext, workerParams) {

    override fun doWork(): Result {
        SecureClipboardHelper.clearClipboardUnconditionally(applicationContext)
        return Result.success()
    }
}
