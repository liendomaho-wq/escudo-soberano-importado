package ve.soberania.escudo.service

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import ve.soberania.escudo.EscudoSoberanoApp
import ve.soberania.escudo.domain.notify.NotificationScamFilter

class ScamNotificationListenerService : NotificationListenerService() {

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val notification = sbn ?: return
        val extras = notification.notification?.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()
            ?: extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
        val engine = (application as? EscudoSoberanoApp)?.container?.heuristicEngine
        val filter = NotificationScamFilter(engine ?: return)
        val verdict = filter.evaluate(notification.packageName, title, text)
        if (verdict.shouldAlert) {
            DefenseAlertNotifier.notifyScam(
                context = this,
                sourcePackage = notification.packageName,
                score = verdict.score,
                ruleIds = verdict.ruleIds
            )
        }
    }
}
