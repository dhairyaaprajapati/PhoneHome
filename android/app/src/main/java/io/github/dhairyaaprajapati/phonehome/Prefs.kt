package io.github.dhairyaaprajapati.phonehome

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject

/**
 * Settings and state. Stored in *device-protected* storage so PhoneHome keeps working right after
 * a reboot, before anyone has unlocked the phone (Android "Direct Boot").
 *
 * The private signing key is NOT stored here: it lives in the Android Keystore (see [DeviceKey]).
 */
class Prefs(context: Context) {
    private val sp: SharedPreferences = context.applicationContext
        .createDeviceProtectedStorageContext()
        .getSharedPreferences(FILE, Context.MODE_PRIVATE)

    private fun str(key: String, default: String = ""): String = sp.getString(key, default) ?: default
    private fun putStr(key: String, value: String) {
        sp.edit().putString(key, value).apply()
    }

    // Pairing
    var serverUrl: String
        get() = str("server_url")
        set(value) = putStr("server_url", value)
    var deviceId: String
        get() = str("device_id")
        set(value) = putStr("device_id", value)
    var serverPublicKey: String
        get() = str("server_public_key")
        set(value) = putStr("server_public_key", value)
    var serverFingerprint: String
        get() = str("server_fingerprint")
        set(value) = putStr("server_fingerprint", value)
    var deviceFingerprint: String
        get() = str("device_fingerprint")
        set(value) = putStr("device_fingerprint", value)
    var keyLevel: String
        get() = str("key_level", "unknown")
        set(value) = putStr("key_level", value)
    var softPrivateKey: String
        get() = str("soft_private_key")
        set(value) = putStr("soft_private_key", value)
    var softPublicKey: String
        get() = str("soft_public_key")
        set(value) = putStr("soft_public_key", value)

    val isPaired: Boolean
        get() = serverUrl.isNotEmpty() && deviceId.isNotEmpty() && serverPublicKey.isNotEmpty()

    // Protection state and the server's latest instructions
    var protectionOn: Boolean
        get() = sp.getBoolean("protection_on", false)
        set(value) {
            sp.edit().putBoolean("protection_on", value).apply()
        }
    var mode: String
        get() = str("mode", MODE_NORMAL)
        set(value) = putStr("mode", value)
    var lostMessage: String
        get() = str("lost_message")
        set(value) = putStr("lost_message", value)
    var lostContact: String
        get() = str("lost_contact")
        set(value) = putStr("lost_contact", value)
    var lostSiren: Boolean
        get() = sp.getBoolean("lost_siren", false)
        set(value) {
            sp.edit().putBoolean("lost_siren", value).apply()
        }
    var heartbeatSeconds: Int
        get() = sp.getInt("heartbeat_seconds", 900)
        set(value) {
            sp.edit().putInt("heartbeat_seconds", value).apply()
        }
    var pollWaitSeconds: Int
        get() = sp.getInt("poll_wait_seconds", 50)
        set(value) {
            sp.edit().putInt("poll_wait_seconds", value).apply()
        }
    var suppressLostUntil: Long
        get() = sp.getLong("suppress_lost_until", 0L)
        set(value) {
            sp.edit().putLong("suppress_lost_until", value).apply()
        }

    // Health, shown in the app and the notification
    var lastContact: Long
        get() = sp.getLong("last_contact", 0L)
        set(value) {
            sp.edit().putLong("last_contact", value).apply()
        }
    var lastError: String
        get() = str("last_error")
        set(value) = putStr("last_error", value)

    // "Show a message" command
    var messageText: String
        get() = str("message_text")
        set(value) = putStr("message_text", value)
    var messageContact: String
        get() = str("message_contact")
        set(value) = putStr("message_contact", value)

    // Owner pattern (PBKDF2 hash, never the pattern itself)
    var ownerSecretHash: String
        get() = str("owner_secret_hash")
        set(value) = putStr("owner_secret_hash", value)
    var secretFailures: Int
        get() = sp.getInt("secret_failures", 0)
        set(value) {
            sp.edit().putInt("secret_failures", value).apply()
        }
    var secretLockedUntil: Long
        get() = sp.getLong("secret_locked_until", 0L)
        set(value) {
            sp.edit().putLong("secret_locked_until", value).apply()
        }

    // Bank Guard
    var bankGuardOn: Boolean
        get() = sp.getBoolean("bank_guard_on", false)
        set(value) {
            sp.edit().putBoolean("bank_guard_on", value).apply()
        }
    /** Also ask for the owner check before Settings and app stores, so Bank Guard can't simply be switched off. */
    var guardSystemApps: Boolean
        get() = sp.getBoolean("guard_system_apps", true)
        set(value) {
            sp.edit().putBoolean("guard_system_apps", value).apply()
        }
    var intruderPhoto: Boolean
        get() = sp.getBoolean("intruder_photo", false)
        set(value) {
            sp.edit().putBoolean("intruder_photo", value).apply()
        }
    /** A fingerprint/face change has been reported; cleared when the owner trusts the new biometrics. */
    var biometricChangeReported: Boolean
        get() = sp.getBoolean("biometric_change_reported", false)
        set(value) {
            sp.edit().putBoolean("biometric_change_reported", value).apply()
        }

    var lastBootReported: Int
        get() = sp.getInt("last_boot_reported", -2)
        set(value) {
            sp.edit().putInt("last_boot_reported", value).apply()
        }

    // Protected apps: Bank Guard asks for the owner check before they open; in Lost Mode they lock the phone instantly
    var protectedPackages: Set<String>
        get() = sp.getStringSet("protected_packages", emptySet())?.toSet() ?: emptySet()
        set(value) {
            sp.edit().putStringSet("protected_packages", value).apply()
        }

    // ---- Commands already carried out (the server may deliver a command more than once) ----
    fun isCommandDone(id: Long): Boolean {
        synchronized(LOCK) {
            return doneIds().contains(id)
        }
    }

    fun markCommandDone(id: Long) {
        synchronized(LOCK) {
            val ids = (doneIds() + id).takeLast(50)
            putStr("done_commands", JSONArray(ids).toString())
        }
    }

    private fun doneIds(): List<Long> {
        val array = try {
            JSONArray(str("done_commands", "[]"))
        } catch (e: Exception) {
            JSONArray()
        }
        return (0 until array.length()).map { array.optLong(it) }
    }

    // ---- Outgoing event queue: survives crashes, reboots and dead zones ----
    fun queueEvent(event: JSONObject) {
        synchronized(LOCK) {
            val all = events()
            all.put(event)
            val kept = JSONArray()
            val start = maxOf(0, all.length() - MAX_EVENTS)
            for (i in start until all.length()) kept.put(all.get(i))
            // commit(), not apply(): this may be the last thing that happens before the battery is pulled.
            sp.edit().putString("events", kept.toString()).commit()
        }
    }

    fun peekEvents(max: Int): List<JSONObject> {
        synchronized(LOCK) {
            val all = events()
            val out = ArrayList<JSONObject>()
            for (i in 0 until minOf(all.length(), max)) {
                all.optJSONObject(i)?.let { out.add(it) }
            }
            return out
        }
    }

    fun dropEvents(ids: Set<String>) {
        if (ids.isEmpty()) return
        synchronized(LOCK) {
            val all = events()
            val kept = JSONArray()
            for (i in 0 until all.length()) {
                val event = all.optJSONObject(i) ?: continue
                if (event.optString("id") !in ids) kept.put(event)
            }
            sp.edit().putString("events", kept.toString()).commit()
        }
    }

    fun pendingEventCount(): Int {
        synchronized(LOCK) {
            return events().length()
        }
    }

    private fun events(): JSONArray = try {
        JSONArray(str("events", "[]"))
    } catch (e: Exception) {
        JSONArray()
    }

    /** Forget the server (used when unpairing). The protected apps, Bank Guard settings and owner pattern are kept. */
    fun clearPairing() {
        sp.edit()
            .remove("server_url").remove("device_id").remove("server_public_key")
            .remove("server_fingerprint").remove("device_fingerprint").remove("key_level")
            .remove("soft_private_key").remove("soft_public_key").remove("protection_on")
            .remove("mode").remove("lost_message").remove("lost_contact").remove("lost_siren")
            .remove("events").remove("done_commands").remove("last_contact").remove("last_error")
            .commit()
    }

    companion object {
        const val FILE = "phonehome"
        const val MODE_NORMAL = "normal"
        const val MODE_LOST = "lost"
        private const val MAX_EVENTS = 200
        private val LOCK = Any()
    }
}
