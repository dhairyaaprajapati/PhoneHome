package io.github.dhairyaaprajapati.phonehome

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.location.Location
import android.os.SystemClock
import android.provider.Settings
import java.util.UUID
import org.json.JSONObject

/** Queues security events (durably) and asks the service to send them right away. */
object Events {
    fun build(type: String, data: JSONObject = JSONObject(), location: Location? = null): JSONObject {
        val event = JSONObject()
            .put("id", UUID.randomUUID().toString())
            .put("type", type)
            .put("ts", System.currentTimeMillis() / 1000)
            .put("data", data)
        if (location != null) event.put("location", Locator.toJson(location)) else event.put("needs_location", true)
        return event
    }

    fun record(context: Context, type: String, data: JSONObject = JSONObject(), location: Location? = null) {
        val prefs = Prefs(context)
        if (!prefs.isPaired || !prefs.protectionOn) return  // nothing is recorded while protection is off
        prefs.queueEvent(build(type, data, location))
        GuardService.start(context, GuardService.ACTION_FLUSH)
    }
}

/** Restarts protection after a reboot and reports the power-on, even before the first unlock. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val prefs = Prefs(context)
        if (!prefs.isPaired || !prefs.protectionOn) return
        when (intent.action) {
            Intent.ACTION_LOCKED_BOOT_COMPLETED, Intent.ACTION_BOOT_COMPLETED -> {
                val bootCount = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
                if (bootCount == -1 || bootCount != prefs.lastBootReported) {
                    prefs.lastBootReported = bootCount
                    val locked = intent.action == Intent.ACTION_LOCKED_BOOT_COMPLETED
                    Events.record(context, "boot", JSONObject().put("locked", locked))
                }
                GuardService.start(context)
            }
            Intent.ACTION_MY_PACKAGE_REPLACED -> GuardService.start(context)
        }
    }
}

/** A backstop alarm every 15 minutes, in case the service was stopped or its connection is stuck. */
object Watchdog {
    private const val INTERVAL_MS = 15 * 60 * 1000L

    private fun intent(context: Context): PendingIntent = PendingIntent.getBroadcast(
        context, 10, Intent(context, WatchdogReceiver::class.java),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    fun schedule(context: Context) {
        val alarms = context.getSystemService(AlarmManager::class.java) ?: return
        alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + INTERVAL_MS, intent(context))
    }

    fun cancel(context: Context) {
        context.getSystemService(AlarmManager::class.java)?.cancel(intent(context))
    }
}

class WatchdogReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val prefs = Prefs(context)
        if (!prefs.isPaired || !prefs.protectionOn) return
        GuardService.start(context, GuardService.ACTION_FLUSH)
        Watchdog.schedule(context)
    }
}

/** Buttons on notifications. */
class ActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == ACTION_STOP_RING) {
            Siren.stop(context)
            Notifications.cancel(context, Notifications.ID_ALARM)
        }
    }

    companion object {
        const val ACTION_STOP_RING = "io.github.dhairyaaprajapati.phonehome.STOP_RING"
    }
}
