package io.github.dhairyaaprajapati.phonehome

import android.annotation.SuppressLint
import android.content.Context
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Bundle
import android.os.HandlerThread
import android.os.SystemClock
import android.util.Log
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.json.JSONObject

/**
 * Location from the platform LocationManager (GPS, network and fused providers).
 * No Google Play Services needed, so it also works on de-Googled phones.
 */
object Locator {
    private const val TAG = "PhoneHome"
    private const val FUSED = "fused"  // LocationManager.FUSED_PROVIDER, available on Android 12+

    fun listener(onFix: (Location) -> Unit): LocationListener = object : LocationListener {
        override fun onLocationChanged(location: Location) = onFix(location)
        // Implemented explicitly: on Android 10 these are still abstract and a missing one would crash.
        override fun onProviderEnabled(provider: String) {}
        override fun onProviderDisabled(provider: String) {}
        @Deprecated("Deprecated in Java")
        override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) {}
    }

    fun ageMillis(location: Location): Long =
        (SystemClock.elapsedRealtimeNanos() - location.elapsedRealtimeNanos) / 1_000_000

    /** Prefer a fix that is much newer; otherwise the more accurate one. */
    fun isBetter(candidate: Location, current: Location): Boolean {
        val newerBy = ageMillis(current) - ageMillis(candidate)
        if (newerBy > 60_000) return true
        if (newerBy < -60_000) return false
        val candidateAccuracy = if (candidate.hasAccuracy()) candidate.accuracy else Float.MAX_VALUE
        val currentAccuracy = if (current.hasAccuracy()) current.accuracy else Float.MAX_VALUE
        return candidateAccuracy < currentAccuracy || (candidateAccuracy == currentAccuracy && newerBy > 0)
    }

    @SuppressLint("MissingPermission")
    fun lastKnown(context: Context): Location? {
        if (!Permissions.location(context)) return null
        val manager = context.getSystemService(LocationManager::class.java) ?: return null
        var best: Location? = null
        for (provider in listOf(FUSED, LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)) {
            val fix = try {
                manager.getLastKnownLocation(provider)
            } catch (e: Exception) {
                null
            } ?: continue
            val current = best
            if (current == null || isBetter(fix, current)) best = fix
        }
        return best
    }

    /** A fresh fix, waiting up to [timeoutMs]; falls back to the best last-known location. */
    @SuppressLint("MissingPermission")
    fun current(context: Context, timeoutMs: Long): Location? {
        if (!Permissions.location(context)) return null
        val manager = context.getSystemService(LocationManager::class.java) ?: return null
        val enabled = try {
            manager.getProviders(true)
        } catch (e: Exception) {
            emptyList<String>()
        }
        val providers = listOf(FUSED, LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER).filter { it in enabled }
        if (providers.isEmpty()) return lastKnown(context)

        val lock = Any()
        var best: Location? = null
        val goodEnough = CountDownLatch(1)
        val thread = HandlerThread("phonehome-locate").apply { start() }
        val listeners = providers.map { provider ->
            provider to listener { fix ->
                synchronized(lock) {
                    val current = best
                    if (current == null || isBetter(fix, current)) best = fix
                    if (fix.hasAccuracy() && fix.accuracy <= 25f) goodEnough.countDown()
                }
            }
        }
        try {
            for ((provider, l) in listeners) manager.requestLocationUpdates(provider, 0L, 0f, l, thread.looper)
            goodEnough.await(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (e: Exception) {
            Log.w(TAG, "Location request failed", e)
        } finally {
            for ((_, l) in listeners) {
                try {
                    manager.removeUpdates(l)
                } catch (e: Exception) {
                    Log.w(TAG, "removeUpdates failed", e)
                }
            }
            thread.quitSafely()
        }
        val fresh = synchronized(lock) { best }
        val fallback = lastKnown(context)
        return when {
            fresh == null -> fallback
            fallback != null && isBetter(fallback, fresh) -> fallback
            else -> fresh
        }
    }

    fun toJson(location: Location): JSONObject {
        val json = JSONObject()
            .put("lat", location.latitude)
            .put("lon", location.longitude)
            .put("provider", location.provider ?: "unknown")
            .put("time", location.time)
        if (location.hasAccuracy()) json.put("accuracy", location.accuracy.toDouble())
        if (location.hasAltitude()) json.put("altitude", location.altitude)
        if (location.hasSpeed()) json.put("speed", location.speed.toDouble())
        if (location.hasBearing()) json.put("bearing", location.bearing.toDouble())
        return json
    }
}

/** Continuous tracking used in Lost Mode: GPS stays warm, so every 30-second report is fresh. */
class LiveLocation(context: Context) {
    private val context = context.applicationContext
    private val thread = HandlerThread("phonehome-live")
    private val listeners = ArrayList<LocationListener>()
    @Volatile private var best: Location? = null

    @SuppressLint("MissingPermission")
    fun start() {
        if (!Permissions.location(context)) return
        val manager = context.getSystemService(LocationManager::class.java) ?: return
        thread.start()
        val enabled = try {
            manager.getProviders(true)
        } catch (e: Exception) {
            emptyList<String>()
        }
        for (provider in listOf("fused", LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)) {
            if (provider !in enabled) continue
            val l = Locator.listener { fix ->
                val current = best
                if (current == null || Locator.isBetter(fix, current)) best = fix
            }
            try {
                manager.requestLocationUpdates(provider, 10_000L, 0f, l, thread.looper)
                listeners.add(l)
            } catch (e: Exception) {
                Log.w("PhoneHome", "Live updates from $provider failed", e)
            }
        }
    }

    /** The best fix from the last two minutes, if any. */
    fun latest(): Location? = best?.takeIf { Locator.ageMillis(it) < 120_000 }

    fun stop() {
        val manager = context.getSystemService(LocationManager::class.java)
        for (l in listeners) {
            try {
                manager?.removeUpdates(l)
            } catch (e: Exception) {
                Log.w("PhoneHome", "removeUpdates failed", e)
            }
        }
        listeners.clear()
        thread.quitSafely()
    }
}
