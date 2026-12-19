package io.github.dhairyaaprajapati.phonehome

import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.location.Location
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import javax.net.ssl.SSLException
import kotlin.math.roundToInt
import org.json.JSONArray
import org.json.JSONObject

/**
 * The protection service: a visible foreground service that
 *  - long-polls the server so remote commands arrive within a second or two (no Google push needed),
 *  - sends a heartbeat with status and location (every 15 minutes, or every 30 seconds in Lost Mode),
 *  - reports power-off ("last gasp"), airplane mode, wrong PINs and boots as they happen,
 *  - runs Bank Guard (owner check before protected apps) and Lost Mode: lock, live tracking,
 *    App Shield, the lost-phone screen and the optional siren,
 *  - uploads intruder photos taken by the owner-check screen.
 *
 * It also starts in Direct Boot, so a stolen phone that is rebooted reports in before anyone unlocks it.
 */
class GuardService : Service() {

    companion object {
        private const val TAG = "PhoneHome"
        const val ACTION_START = "io.github.dhairyaaprajapati.phonehome.START"
        const val ACTION_FLUSH = "io.github.dhairyaaprajapati.phonehome.FLUSH"
        private const val ACTION_QUICKBOOT_POWEROFF = "android.intent.action.QUICKBOOT_POWEROFF"
        private const val MIN_BACKOFF = 5_000L
        private const val MAX_BACKOFF = 5 * 60_000L
        private const val LOST_SIREN_SECONDS = 300

        @Volatile private var instance: GuardService? = null

        val isRunning: Boolean get() = instance != null

        /**
         * Start protection, or nudge it if it is already running. Safe to call from anywhere.
         * From the background, Android only allows a location service once "Allow all the time" is granted.
         */
        fun start(context: Context, action: String = ACTION_START, fromForeground: Boolean = false) {
            val prefs = Prefs(context)
            if (!prefs.isPaired || !prefs.protectionOn) return
            val running = instance
            if (running != null) {
                running.handle(action)
                return
            }
            if (!Permissions.location(context)) return
            if (!fromForeground && !Permissions.backgroundLocation(context)) {
                Log.w(TAG, "Not starting from the background: location isn't allowed all the time")
                return
            }
            try {
                context.startForegroundService(Intent(context, GuardService::class.java).setAction(action))
            } catch (e: Exception) {
                Log.w(TAG, "Couldn't start the protection service", e)
            }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, GuardService::class.java))
        }

        /** Lost Mode was ended on the phone with the recovery PIN. */
        /** Bank Guard or protected-app settings changed in the app. */
        fun settingsChanged() {
            instance?.updateWatcher()
        }

        fun lostModeEndedLocally() {
            val service = instance ?: return
            service.submit { service.enterMode(Prefs.MODE_NORMAL, initial = false) }
        }

        /** Send one event immediately, outside the service (used just before protection is switched off). */
        fun sendNow(context: Context, type: String): Boolean {
            val prefs = Prefs(context)
            if (!prefs.isPaired) return false
            prefs.queueEvent(Events.build(type, JSONObject(), Locator.lastKnown(context)))
            return try {
                val events = prefs.peekEvents(50)
                val payload = JSONObject()
                    .put("status", DeviceState.status(context, prefs))
                    .put("events", JSONArray(events))
                Api(context).checkin(payload)
                prefs.dropEvents(events.map { it.optString("id") }.toSet())
                true
            } catch (e: Exception) {
                Log.w(TAG, "Couldn't send $type", e)
                false
            }
        }
    }

    private lateinit var prefs: Prefs
    private lateinit var api: Api
    private val worker: ExecutorService = Executors.newSingleThreadExecutor()
    @Volatile private var running = false
    @Volatile private var lastHeartbeat = 0L
    private var receiversRegistered = false
    private var watcher: AppWatcher? = null
    private var live: LiveLocation? = null
    private val watcherListener = object : AppWatcher.Listener {
        override fun onShieldBlock(packageName: String, label: String) {
            prefs.queueEvent(Events.build("shield_block", JSONObject().put("app", label).put("package", packageName), live?.latest()))
            handle(ACTION_FLUSH)
        }

        override fun onGuardUnavailable() {
            prefs.queueEvent(Events.build("guard_unavailable", JSONObject(), live?.latest()))
            handle(ACTION_FLUSH)
        }
    }
    private var lostWakeLock: PowerManager.WakeLock? = null
    private var lastNotificationText = ""
    private val pendingResults = ArrayList<JSONObject>()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        prefs = Prefs(this)
        api = Api(this)
        Notifications.createChannels(this)
        instance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!goForeground()) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (!prefs.isPaired || !prefs.protectionOn) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        if (!running) startLoops()
        handle(intent?.action ?: ACTION_START)
        Watchdog.schedule(this)
        return START_STICKY  // if Android kills us, it restarts us
    }

    override fun onDestroy() {
        running = false
        if (receiversRegistered) {
            try {
                unregisterReceiver(systemReceiver)
            } catch (e: Exception) {
                Log.w(TAG, "unregisterReceiver failed", e)
            }
        }
        watcher?.stop()
        live?.stop()
        releaseLostWakeLock()
        worker.shutdownNow()
        instance = null
        super.onDestroy()
    }

    private fun goForeground(): Boolean = try {
        lastNotificationText = getString(R.string.guard_connecting)
        startForeground(Notifications.ID_GUARD, Notifications.guard(this, lastNotificationText), ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION)
        true
    } catch (e: Exception) {
        Log.e(TAG, "Couldn't enter the foreground", e)
        false
    }

    fun handle(action: String) {
        if (action == ACTION_FLUSH) submit { checkin(source = null) }
    }

    private fun submit(task: () -> Unit) {
        if (worker.isShutdown) return
        try {
            worker.execute { withWakeLock(task) }
        } catch (e: RejectedExecutionException) {
            Log.w(TAG, "Worker is shut down", e)
        }
    }

    private fun withWakeLock(task: () -> Unit) {
        val lock = getSystemService(PowerManager::class.java)?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "PhoneHome:work")
        try {
            lock?.acquire(2 * 60_000L)
            task()
        } catch (e: Exception) {
            Log.w(TAG, "Background task failed", e)
        } finally {
            if (lock != null && lock.isHeld) lock.release()
        }
    }

    // ------------------------------------------------------------------ loops

    private fun startLoops() {
        running = true
        registerReceivers()
        enterMode(prefs.mode, initial = true)
        Thread({ pollLoop() }, "phonehome-poll").apply {
            isDaemon = true
            start()
        }
        submitHeartbeat()
    }

    private fun pollLoop() {
        var backoff = MIN_BACKOFF
        while (running && prefs.isPaired && prefs.protectionOn) {
            try {
                val reply = api.poll(prefs.pollWaitSeconds.coerceIn(5, 55))
                backoff = MIN_BACKOFF
                onContact(null)
                if (reply != null) submit { handleReply(reply, 0) }
            } catch (e: Exception) {
                onContact(describe(e))
                try {
                    Thread.sleep(backoff)
                } catch (interrupted: InterruptedException) {
                    return
                }
                backoff = (backoff * 2).coerceAtMost(MAX_BACKOFF)
            }
            if (SystemClock.elapsedRealtime() - lastHeartbeat >= prefs.heartbeatSeconds * 1000L) submitHeartbeat()
        }
    }

    private fun submitHeartbeat() {
        lastHeartbeat = SystemClock.elapsedRealtime()
        submit {
            if (prefs.mode == Prefs.MODE_LOST) renewLostWakeLock()
            checkBiometrics()
            checkin(source = if (prefs.mode == Prefs.MODE_LOST) "lost" else "heartbeat")
        }
    }

    /**
     * Tripwire: the biometric key is destroyed the moment someone adds a fingerprint or face (which
     * needs only your PIN). Checked on every heartbeat and whenever the screen turns on, off or unlocks.
     */
    private fun checkBiometrics() {
        if (BiometricKey.check() is BiometricKey.Check.Changed) BiometricKey.reportChange(this, "background")
    }

    /**
     * One round trip carrying status, a location (if [source] is set), queued events and command results.
     * [quick] is for the last moments before power-off: short timeouts, no fresh GPS fix, no commands.
     */
    private fun checkin(source: String?, location: Location? = null, quick: Boolean = false, depth: Int = 0) {
        val fix = location ?: if (source != null) bestLocation() else null
        val events = prefs.peekEvents(50)
        val eventsJson = JSONArray()
        var eventFix: Location? = null
        for (event in events) {
            if (event.optBoolean("needs_location")) {
                if (eventFix == null) {
                    eventFix = fix ?: live?.latest() ?: if (quick) Locator.lastKnown(this) else Locator.current(this, 10_000)
                }
                event.remove("needs_location")
                eventFix?.let { event.put("location", Locator.toJson(it)) }
            }
            eventsJson.put(event)
        }
        val results = synchronized(pendingResults) { ArrayList(pendingResults) }
        val payload = JSONObject()
            .put("status", DeviceState.status(this, prefs))
            .put("events", eventsJson)
            .put("results", JSONArray(results))
        if (fix != null) {
            payload.put("location", Locator.toJson(fix))
            payload.put("location_source", source ?: "heartbeat")
        }
        try {
            val reply = api.checkin(payload, quick)
            prefs.dropEvents(events.map { it.optString("id") }.toSet())
            synchronized(pendingResults) { pendingResults.removeAll(results.toSet()) }
            onContact(null)
            if (quick) {
                reply.optJSONObject("config")?.let { applyConfig(it) }
            } else {
                handleReply(reply, depth)
                uploadPhotos()
            }
        } catch (e: Exception) {
            onContact(describe(e))
        }
    }

    private fun bestLocation(): Location? = live?.latest() ?: Locator.current(this, 15_000)

    private fun handleReply(reply: JSONObject, depth: Int) {
        reply.optJSONObject("config")?.let { applyConfig(it) }
        var locateFix: Location? = null
        val commands = reply.optJSONArray("commands")
        if (commands != null) {
            for (i in 0 until commands.length()) {
                val command = commands.optJSONObject(i) ?: continue
                val fix = runCommand(command)
                if (fix != null) locateFix = fix
            }
        }
        val hasResults = synchronized(pendingResults) { pendingResults.isNotEmpty() }
        if ((hasResults || locateFix != null) && depth < 3) {
            // Report results straight away, with the fresh location if a "locate" asked for one.
            checkin(source = if (locateFix != null) "locate" else null, location = locateFix, depth = depth + 1)
        }
    }

    // ------------------------------------------------------------------ commands

    private fun runCommand(command: JSONObject): Location? {
        val id = command.optLong("id", -1L)
        if (id < 0) return null
        if (prefs.isCommandDone(id)) {
            addResult(id, true, "Already done")
            return null
        }
        prefs.markCommandDone(id)  // mark first, so a crash halfway never repeats it
        val type = command.optString("type")
        val params = command.optJSONObject("params") ?: JSONObject()
        var fix: Location? = null
        val (ok, detail) = try {
            when (type) {
                "locate" -> {
                    val found = Locator.current(this, 25_000)
                    fix = found
                    when {
                        found == null -> Pair(false, "No location fix. Is location switched on?")
                        found.hasAccuracy() -> Pair(true, "Within ${found.accuracy.roundToInt()} m")
                        else -> Pair(true, "Location sent")
                    }
                }
                "ring" -> {
                    val seconds = params.optInt("seconds", 30).coerceIn(5, 300)
                    Siren.start(this, seconds)
                    Notifications.ringing(this, seconds, allowStop = prefs.mode != Prefs.MODE_LOST)
                    Pair(true, "Ringing for $seconds s")
                }
                "stop_ring" -> {
                    Siren.stop(this)
                    Notifications.cancel(this, Notifications.ID_ALARM)
                    Pair(true, "Stopped")
                }
                "lock" -> if (DeviceAdmin.lockNow(this)) Pair(true, "Locked") else Pair(false, "Device admin is switched off on the phone")
                "message" -> {
                    prefs.messageText = params.optString("text").take(300)
                    prefs.messageContact = params.optString("contact").take(80)
                    showScreen(LostActivity.MODE_MESSAGE)
                    Pair(true, "Shown on screen")
                }
                else -> Pair(false, "This app version doesn't know the command '$type'")
            }
        } catch (e: Exception) {
            Pair(false, e.message ?: e.javaClass.simpleName)
        }
        addResult(id, ok, detail)
        return fix
    }

    private fun addResult(id: Long, ok: Boolean, detail: String) {
        val result = JSONObject().put("id", id).put("status", if (ok) "done" else "failed").put("detail", detail.take(400))
        synchronized(pendingResults) { pendingResults.add(result) }
    }

    // ------------------------------------------------------------------ modes

    private fun applyConfig(config: JSONObject) {
        prefs.heartbeatSeconds = config.optInt("heartbeat_seconds", 900).coerceIn(15, 3600)
        prefs.pollWaitSeconds = config.optInt("poll_wait_seconds", 50).coerceIn(5, 55)
        val sirenBefore = prefs.lostSiren
        val lost = config.optJSONObject("lost")
        prefs.lostMessage = lost?.optString("message", "") ?: ""
        prefs.lostContact = lost?.optString("contact", "") ?: ""
        prefs.lostSiren = lost?.optBoolean("siren", false) ?: false
        var wanted = if (config.optString("mode") == Prefs.MODE_LOST) Prefs.MODE_LOST else Prefs.MODE_NORMAL
        // Just ended Lost Mode with the PIN? Give the server a moment to hear about it.
        if (wanted == Prefs.MODE_LOST && System.currentTimeMillis() < prefs.suppressLostUntil) wanted = Prefs.MODE_NORMAL
        if (wanted != prefs.mode) {
            prefs.mode = wanted
            enterMode(wanted, initial = false)
        } else if (wanted == Prefs.MODE_LOST && prefs.lostSiren && !sirenBefore) {
            Siren.start(this, LOST_SIREN_SECONDS)
        }
        refreshNotification()
    }

    private fun enterMode(mode: String, initial: Boolean) {
        if (mode == Prefs.MODE_LOST) {
            if (!initial) DeviceAdmin.lockNow(this)
            renewLostWakeLock()
            if (live == null) live = LiveLocation(this).also { it.start() }
            showScreen(LostActivity.MODE_LOST)
            if (!initial && prefs.lostSiren) Siren.start(this, LOST_SIREN_SECONDS)
            lastHeartbeat = 0L  // report straight away at the faster rate
        } else {
            live?.stop()
            live = null
            releaseLostWakeLock()
            Notifications.cancel(this, Notifications.ID_LOST)
            LostActivity.closeIfOpen()
            if (!initial) Siren.stop(this)
        }
        updateWatcher()
        refreshNotification()
    }

    /** The app watcher runs whenever Bank Guard is on or the phone is in Lost Mode (and usage access is granted). */
    @Synchronized
    private fun updateWatcher() {
        val needed = running && Permissions.usageAccess(this) && (prefs.mode == Prefs.MODE_LOST || prefs.bankGuardOn)
        val current = watcher
        if (needed && current == null) {
            watcher = AppWatcher(this, watcherListener).also { it.start() }
        } else if (!needed && current != null) {
            current.stop()
            watcher = null
        }
    }

    /** Intruder photos go up after the events they belong to, so the dashboard can attach them. */
    private fun uploadPhotos() {
        for (file in PhotoQueue.pending(this)) {
            try {
                api.uploadPhoto(file.nameWithoutExtension, file.readBytes())
                file.delete()
            } catch (e: ApiException) {
                if (e.status == 413 || e.status == 422) file.delete() else break  // rejected for good, or try again later
            } catch (e: Exception) {
                break
            }
        }
    }

    private fun showScreen(mode: String) {
        val lost = mode == LostActivity.MODE_LOST
        val title = getString(if (lost) R.string.lost_title else R.string.message_title)
        val text = if (lost) prefs.lostMessage else prefs.messageText
        Notifications.fullScreen(this, mode, title, text)
        // Also open it directly: Android allows this when "Display over other apps" is on, and ignores it otherwise.
        try {
            startActivity(Intent(this, LostActivity::class.java).putExtra(LostActivity.EXTRA_MODE, mode).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (e: Exception) {
            Log.w(TAG, "Couldn't open the full-screen page", e)
        }
    }

    private fun renewLostWakeLock() {
        val lock = lostWakeLock ?: getSystemService(PowerManager::class.java)
            ?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "PhoneHome:lost")
            ?.also {
                it.setReferenceCounted(false)
                lostWakeLock = it
            }
        // Lost Mode keeps the CPU awake for reliable 30-second reports. Capped, and renewed by each heartbeat.
        lock?.acquire(30 * 60_000L)
    }

    private fun releaseLostWakeLock() {
        val lock = lostWakeLock
        if (lock != null && lock.isHeld) lock.release()
        lostWakeLock = null
    }

    // ------------------------------------------------------------------ system events

    private val systemReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SHUTDOWN, ACTION_QUICKBOOT_POWEROFF -> lastGasp(goAsync())
                Intent.ACTION_AIRPLANE_MODE_CHANGED -> {
                    if (intent.getBooleanExtra("state", false)) {
                        val fix = live?.latest() ?: Locator.lastKnown(context)
                        prefs.queueEvent(Events.build("airplane_mode", JSONObject().put("enabled", true), fix))
                        submit { checkin(source = null, quick = true) }  // the radio may still be up for a moment
                    }
                }
                Intent.ACTION_SCREEN_OFF -> {
                    GuardSession.clear()  // the owner check is needed again after the screen goes off
                    submit { checkBiometrics() }
                }
                Intent.ACTION_SCREEN_ON -> {
                    if (prefs.mode == Prefs.MODE_LOST && !LostActivity.isVisible) showScreen(LostActivity.MODE_LOST)
                    submit { checkBiometrics() }
                }
                Intent.ACTION_USER_PRESENT -> submit { checkBiometrics() }
            }
        }
    }

    private fun registerReceivers() {
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SHUTDOWN)
            addAction(ACTION_QUICKBOOT_POWEROFF)
            addAction(Intent.ACTION_AIRPLANE_MODE_CHANGED)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_USER_PRESENT)
        }
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(systemReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(systemReceiver, filter)
        }
        receiversRegistered = true
    }

    /**
     * The phone is powering off. Android gives broadcast receivers a few seconds, and the network is
     * still up, so save the event to disk first and then try to send it along with the last location.
     */
    private fun lastGasp(pending: BroadcastReceiver.PendingResult) {
        val fix = live?.latest() ?: Locator.lastKnown(this)
        prefs.queueEvent(Events.build("shutdown", JSONObject(), fix))
        Thread({
            try {
                checkin(source = null, quick = true)
            } finally {
                pending.finish()
            }
        }, "phonehome-last-gasp").start()
    }

    // ------------------------------------------------------------------ status

    private fun onContact(error: String?) {
        if (!running) return
        if (error == null) {
            prefs.lastContact = System.currentTimeMillis()
            if (prefs.lastError.isNotEmpty()) prefs.lastError = ""
        } else {
            prefs.lastError = error
        }
        refreshNotification()
    }

    @Synchronized
    private fun refreshNotification() {
        if (!running) return
        val text = when {
            prefs.mode == Prefs.MODE_LOST -> getString(R.string.guard_lost)
            prefs.lastError.isNotEmpty() -> getString(R.string.guard_error, prefs.lastError)
            prefs.lastContact > 0 -> getString(R.string.guard_ok)
            else -> getString(R.string.guard_connecting)
        }
        if (text == lastNotificationText) return
        lastNotificationText = text
        Notifications.updateGuard(this, text)
    }

    private fun describe(e: Exception): String = when (e) {
        is ApiException -> e.message ?: "The server refused the request"
        is UnknownHostException -> "No internet, or the server address is wrong"
        is ConnectException -> "Can't reach the server"
        is SocketTimeoutException -> "The server didn't answer in time"
        is SSLException -> "Secure connection failed"
        else -> e.message ?: e.javaClass.simpleName
    }
}
