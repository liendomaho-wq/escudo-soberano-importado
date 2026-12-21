package ve.soberania.escudo.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import ve.soberania.escudo.MainActivity
import ve.soberania.escudo.R

object DefenseAlertNotifier {

    const val EXTRA_FOCUS_PACKAGE = "ve.soberania.escudo.extra.FOCUS_PACKAGE"
    const val EXTRA_OPEN_ESCUDO = "ve.soberania.escudo.extra.OPEN_ESCUDO"

    fun notifyPackageRisk(context: Context, packageName: String, title: String, body: String) {
        notify(
            context = context,
            channelId = CHANNEL_PACKAGE,
            channelName = "Vigilancia de apps nuevas",
            notificationId = packageName.hashCode(),
            title = title,
            body = body,
            packageName = packageName
        )
    }

    fun notifyScam(context: Context, sourcePackage: String, score: Int, ruleIds: List<String>) {
        val rules = ruleIds.take(3).joinToString(", ").ifBlank { "reglas locales" }
        notify(
            context = context,
            channelId = CHANNEL_SCAM,
            channelName = "Escudo antiestafas",
            notificationId = 2407,
            title = "Posible estafa en un mensaje",
            body = "No toques el enlace ni compartas ningún código. Puntuación $score. Señales: $rules.",
            packageName = sourcePackage
        )
    }

    private fun notify(
        context: Context,
        channelId: String,
        channelName: String,
        notificationId: Int,
        title: String,
        body: String,
        packageName: String
    ) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(channelId) == null) {
            manager.createNotificationChannel(
                NotificationChannel(channelId, channelName, NotificationManager.IMPORTANCE_HIGH)
            )
        }
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_OPEN_ESCUDO, true)
            putExtra(EXTRA_FOCUS_PACKAGE, packageName)
        }
        val pending = PendingIntent.getActivity(
            context,
            notificationId,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(pending)
            .build()
        manager.notify(notificationId, notification)
    }

    private const val CHANNEL_PACKAGE = "escudo_package_watch"
    private const val CHANNEL_SCAM = "escudo_scam_watch"
}
