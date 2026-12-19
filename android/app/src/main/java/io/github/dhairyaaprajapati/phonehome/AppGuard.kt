package io.github.dhairyaaprajapati.phonehome

import android.app.KeyguardManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log

/** Remembers that the owner passed the check, until the screen turns off (or 10 minutes pass). */
object GuardSession {
    private const val GRACE_MS = 10 * 60_000L
    @Volatile private var verifiedUntil = 0L

    fun grant() {
        verifiedUntil = SystemClock.elapsedRealtime() + GRACE_MS
    }

    fun clear() {
        verifiedUntil = 0L
    }

    fun isVerified(): Boolean = SystemClock.elapsedRealtime() < verifiedUntil
}

/**
 * Watches which app is on screen and protects the ones you chose (your bank, email, password manager):
 *
 *  - **Bank Guard** (normal mode): before a protected app can be used, PhoneHome asks for your
 *    fingerprint or face (strong biometrics only, never the screen-lock PIN), then your owner
 *    pattern. Fail both and the phone locks. A thief who watched you type your PIN still can't get in.
 *  - **App Shield** (Lost Mode): no questions; opening a protected app locks the phone instantly.
 *
 * Design note: it uses Usage Access (which app is in front) rather than an Accessibility Service.
 * Accessibility could also read the screen and tap buttons: far more power than needed, and the
 * permission most abused by Android banking malware.
 */
class AppWatcher(context: Context, private val listener: Listener) {

    interface Listener {
        fun onShieldBlock(packageName: String, label: String)
        fun onGuardUnavailable()
    }

    private val context = context.applicationContext
    private val handler = Handler(Looper.getMainLooper())
    private val lastReported = HashMap<String, Long>()
    private var lastLaunch = 0L
    private var lastUnavailable = 0L
    @Volatile private var running = false

    private val tick = object : Runnable {
        override fun run() {
            if (!running) return
            try {
                check()
            } catch (e: Exception) {
                Log.w("PhoneHome", "App watcher check failed", e)
            } finally {
                if (running) handler.postDelayed(this, INTERVAL_MS)
            }
        }
    }

    fun start() {
        if (running) return
        running = true
        handler.post(tick)
    }

    fun stop() {
        running = false
        handler.removeCallbacks(tick)
    }

    private fun check() {
        val power = context.getSystemService(PowerManager::class.java)
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        if (power?.isInteractive != true || keyguard?.isKeyguardLocked == true) return
        val foreground = foregroundPackage() ?: return
        if (foreground == context.packageName) return
        val prefs = Prefs(context)
        val now = SystemClock.elapsedRealtime()

        if (prefs.mode == Prefs.MODE_LOST) {
            if (foreground !in prefs.protectedPackages && foreground !in SYSTEM_APPS) return
            DeviceAdmin.lockNow(context)
            if (now - (lastReported[foreground] ?: 0L) > 30_000) {
                lastReported[foreground] = now
                listener.onShieldBlock(foreground, label(foreground))
            }
            return
        }

        if (!prefs.bankGuardOn) return
        val guarded = foreground in prefs.protectedPackages || (prefs.guardSystemApps && foreground in SYSTEM_APPS)
        if (!guarded || GuardSession.isVerified() || VerifyActivity.isShowing) return
        if (now - lastLaunch < 1_500) return
        lastLaunch = now
        if (!Permissions.overlay(context)) {
            // Can't put the check on screen, so fail closed: lock rather than let the app open unchecked.
            DeviceAdmin.lockNow(context)
            if (now - lastUnavailable > 60 * 60_000L) {
                lastUnavailable = now
                listener.onGuardUnavailable()
            }
            return
        }
        try {
            context.startActivity(VerifyActivity.guardIntent(context, foreground, label(foreground)))
        } catch (e: Exception) {
            Log.w("PhoneHome", "Couldn't show the owner check", e)
            DeviceAdmin.lockNow(context)
        }
    }

    /** The app currently on screen, from the last few seconds of usage events. */
    private fun foregroundPackage(): String? {
        val usage = context.getSystemService(UsageStatsManager::class.java) ?: return null
        val end = System.currentTimeMillis()
        val events = usage.queryEvents(end - 10_000, end) ?: return null
        val event = UsageEvents.Event()
        var current: String? = null
        while (events.hasNextEvent()) {
            events.getNextEvent(event)
            when (event.eventType) {
                UsageEvents.Event.ACTIVITY_RESUMED -> current = event.packageName
                UsageEvents.Event.ACTIVITY_PAUSED -> if (event.packageName == current) current = null
            }
        }
        return current
    }

    private fun label(packageName: String): String = try {
        val pm = context.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(packageName, 0)).toString()
    } catch (e: Exception) {
        packageName
    }

    companion object {
        private const val INTERVAL_MS = 500L

        /** Settings and app stores: guarded too, so protection can't be switched off or uninstalled. */
        val SYSTEM_APPS = setOf(
            "com.android.settings",
            "com.google.android.packageinstaller",
            "com.android.packageinstaller",
            "com.android.vending",
        )
    }
}
