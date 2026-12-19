package io.github.dhairyaaprajapati.phonehome

import android.Manifest
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.NotificationManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import android.telephony.TelephonyManager
import org.json.JSONObject

/** What the app is allowed to do. Used by the setup screen and the posture report. */
object Permissions {
    private fun granted(context: Context, permission: String) =
        context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED

    fun location(context: Context) =
        granted(context, Manifest.permission.ACCESS_FINE_LOCATION) || granted(context, Manifest.permission.ACCESS_COARSE_LOCATION)

    fun preciseLocation(context: Context) = granted(context, Manifest.permission.ACCESS_FINE_LOCATION)

    fun backgroundLocation(context: Context) = granted(context, Manifest.permission.ACCESS_BACKGROUND_LOCATION)

    fun notifications(context: Context): Boolean =
        if (Build.VERSION.SDK_INT >= 33) granted(context, Manifest.permission.POST_NOTIFICATIONS)
        else context.getSystemService(NotificationManager::class.java)?.areNotificationsEnabled() ?: true

    fun adminComponent(context: Context) = ComponentName(context, AdminReceiver::class.java)

    fun admin(context: Context): Boolean =
        context.getSystemService(DevicePolicyManager::class.java)?.isAdminActive(adminComponent(context)) ?: false

    fun batteryExempt(context: Context): Boolean =
        context.getSystemService(PowerManager::class.java)?.isIgnoringBatteryOptimizations(context.packageName) ?: false

    fun usageAccess(context: Context): Boolean {
        val ops = context.getSystemService(AppOpsManager::class.java) ?: return false
        return ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName) ==
            AppOpsManager.MODE_ALLOWED
    }

    fun fullScreen(context: Context): Boolean =
        if (Build.VERSION.SDK_INT >= 34) context.getSystemService(NotificationManager::class.java)?.canUseFullScreenIntent() ?: false
        else true

    fun overlay(context: Context): Boolean = Settings.canDrawOverlays(context)

    fun camera(context: Context) = granted(context, Manifest.permission.CAMERA)
}

/** The status report sent with every heartbeat. */
object DeviceState {
    fun status(context: Context, prefs: Prefs): JSONObject = JSONObject()
        .put("battery", battery(context))
        .put("network", network(context))
        .put("sim", sim(context))
        .put("screen", screen(context))
        .put("posture", posture(context, prefs))
        .put("app_version", BuildConfig.VERSION_NAME)
        .put("os", "Android ${Build.VERSION.RELEASE}")
        .put("sdk", Build.VERSION.SDK_INT)
        .put("model", "${Build.MANUFACTURER} ${Build.MODEL}")
        .put("mode_ack", prefs.mode)

    private fun battery(context: Context): JSONObject {
        val manager = context.getSystemService(BatteryManager::class.java)
        val json = JSONObject().put("charging", manager?.isCharging ?: false)
        val level = manager?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1
        if (level in 0..100) json.put("level", level)
        return json
    }

    private fun network(context: Context): JSONObject {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        val caps = manager?.let { it.getNetworkCapabilities(it.activeNetwork) }
        val type = when {
            caps == null -> "none"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
            else -> "other"
        }
        return JSONObject().put("type", type).put("metered", manager?.isActiveNetworkMetered ?: false)
    }

    private fun sim(context: Context): JSONObject {
        // Right after boot the SIM is still starting up; don't report it as missing.
        if (SystemClock.elapsedRealtime() < 90_000) return JSONObject().put("state", "starting")
        val manager = context.getSystemService(TelephonyManager::class.java) ?: return JSONObject().put("state", "unknown")
        val state = when (manager.simState) {
            TelephonyManager.SIM_STATE_ABSENT -> "absent"
            TelephonyManager.SIM_STATE_READY -> "ready"
            TelephonyManager.SIM_STATE_PIN_REQUIRED -> "pin_required"
            TelephonyManager.SIM_STATE_PUK_REQUIRED -> "puk_required"
            TelephonyManager.SIM_STATE_NETWORK_LOCKED -> "network_locked"
            TelephonyManager.SIM_STATE_NOT_READY -> "not_ready"
            TelephonyManager.SIM_STATE_PERM_DISABLED -> "disabled"
            TelephonyManager.SIM_STATE_CARD_IO_ERROR -> "error"
            TelephonyManager.SIM_STATE_CARD_RESTRICTED -> "restricted"
            else -> "unknown"
        }
        val json = JSONObject().put("state", state)
        if (state == "ready") {
            // MCC+MNC and carrier name need no permission; the SIM's serial number is deliberately not read.
            json.put("operator", manager.simOperator ?: "")
            json.put("operator_name", manager.simOperatorName ?: "")
            json.put("country", manager.simCountryIso ?: "")
        }
        return json
    }

    private fun screen(context: Context): JSONObject {
        val power = context.getSystemService(PowerManager::class.java)
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        return JSONObject()
            .put("interactive", power?.isInteractive ?: false)
            .put("locked", keyguard?.isKeyguardLocked ?: true)
    }

    private fun posture(context: Context, prefs: Prefs): JSONObject {
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        val policy = context.getSystemService(DevicePolicyManager::class.java)
        val encryption = policy?.storageEncryptionStatus
        val resolver = context.contentResolver
        return JSONObject()
            .put("screen_lock", keyguard?.isDeviceSecure ?: false)
            .put("encrypted", encryption == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
                encryption == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER)
            .put("patch", Build.VERSION.SECURITY_PATCH)
            .put("adb", Settings.Global.getInt(resolver, Settings.Global.ADB_ENABLED, 0) == 1)
            .put("dev_options", Settings.Global.getInt(resolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1)
            .put("key_level", prefs.keyLevel)
            .put("battery_opt_exempt", Permissions.batteryExempt(context))
            .put("bg_location", Permissions.backgroundLocation(context))
            .put("admin", Permissions.admin(context))
            .put("usage_access", Permissions.usageAccess(context))
            .put("notifications", Permissions.notifications(context))
            .put("owner_secret", OwnerSecret.isSet(context))
            .put("biometric_key", BiometricKey.check().label)
            .put("biometrics_enrolled", BiometricKey.available(context))
            .put("bank_guard", prefs.bankGuardOn && Permissions.usageAccess(context) && Permissions.overlay(context))
            .put("intruder_photo", prefs.intruderPhoto && Permissions.camera(context))
    }
}
