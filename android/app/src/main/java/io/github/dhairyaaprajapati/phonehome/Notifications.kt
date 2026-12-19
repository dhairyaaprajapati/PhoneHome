package io.github.dhairyaaprajapati.phonehome

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon

object Notifications {
    private const val CHANNEL_GUARD = "guard"
    private const val CHANNEL_ALARM = "alarm"
    const val ID_GUARD = 1
    const val ID_ALARM = 2
    const val ID_LOST = 3

    private fun manager(context: Context): NotificationManager? = context.getSystemService(NotificationManager::class.java)

    fun createChannels(context: Context) {
        val manager = manager(context) ?: return
        val guard = NotificationChannel(CHANNEL_GUARD, context.getString(R.string.channel_guard), NotificationManager.IMPORTANCE_LOW)
        guard.setShowBadge(false)
        val alarm = NotificationChannel(CHANNEL_ALARM, context.getString(R.string.channel_alarm), NotificationManager.IMPORTANCE_HIGH)
        alarm.setSound(null, null)  // the siren plays its own sound on the alarm stream
        alarm.enableVibration(false)
        alarm.lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        manager.createNotificationChannel(guard)
        manager.createNotificationChannel(alarm)
    }

    private fun openApp(context: Context): PendingIntent = PendingIntent.getActivity(
        context, 0, Intent(context, MainActivity::class.java),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    /** The always-visible notice. Android requires it for a foreground service, and it keeps PhoneHome honest. */
    fun guard(context: Context, text: String): Notification =
        Notification.Builder(context, CHANNEL_GUARD)
            .setSmallIcon(R.drawable.ic_stat_guard)
            .setContentTitle(context.getString(R.string.guard_title))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(openApp(context))
            .setOngoing(true)
            .setShowWhen(false)
            .setCategory(Notification.CATEGORY_SERVICE)
            .build()

    fun updateGuard(context: Context, text: String) {
        manager(context)?.notify(ID_GUARD, guard(context, text))
    }

    /** "Ring" command. The Stop button is left out in Lost Mode so a thief can't silence it. */
    fun ringing(context: Context, seconds: Int, allowStop: Boolean) {
        val builder = Notification.Builder(context, CHANNEL_ALARM)
            .setSmallIcon(R.drawable.ic_stat_guard)
            .setContentTitle(context.getString(R.string.ringing_title))
            .setContentText(context.getString(R.string.ringing_text, seconds))
            .setCategory(Notification.CATEGORY_ALARM)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setTimeoutAfter(seconds * 1000L)
        if (allowStop) {
            val stop = PendingIntent.getBroadcast(
                context, 2,
                Intent(context, ActionReceiver::class.java).setAction(ActionReceiver.ACTION_STOP_RING),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.addAction(
                Notification.Action.Builder(Icon.createWithResource(context, R.drawable.ic_stat_guard), context.getString(R.string.stop), stop).build(),
            )
        }
        manager(context)?.notify(ID_ALARM, builder.build())
    }

    /** Opens [LostActivity] over the lock screen (full-screen intent), like an incoming call does. */
    fun fullScreen(context: Context, mode: String, title: String, text: String) {
        val intent = Intent(context, LostActivity::class.java)
            .putExtra(LostActivity.EXTRA_MODE, mode)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val pending = PendingIntent.getActivity(
            context, if (mode == LostActivity.MODE_LOST) 3 else 4, intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notification = Notification.Builder(context, CHANNEL_ALARM)
            .setSmallIcon(R.drawable.ic_stat_guard)
            .setContentTitle(title)
            .setContentText(text)
            .setCategory(Notification.CATEGORY_ALARM)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setFullScreenIntent(pending, true)
            .setContentIntent(pending)
            .setOngoing(mode == LostActivity.MODE_LOST)
            .build()
        manager(context)?.notify(ID_LOST, notification)
    }

    fun cancel(context: Context, id: Int) {
        manager(context)?.cancel(id)
    }
}
