package io.github.dhairyaaprajapati.phonehome

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.os.UserHandle
import org.json.JSONObject

/** Thin wrapper so callers don't need to know about DevicePolicyManager. */
object DeviceAdmin {
    /** Lock the screen now. Returns false when device admin isn't switched on. */
    fun lockNow(context: Context): Boolean {
        val policy = context.getSystemService(DevicePolicyManager::class.java) ?: return false
        if (!policy.isAdminActive(Permissions.adminComponent(context))) return false
        return try {
            policy.lockNow()
            true
        } catch (e: SecurityException) {
            false
        }
    }

    fun remove(context: Context) {
        val policy = context.getSystemService(DevicePolicyManager::class.java) ?: return
        if (policy.isAdminActive(Permissions.adminComponent(context))) policy.removeActiveAdmin(Permissions.adminComponent(context))
    }
}

/**
 * Device admin with the two smallest useful policies: force-lock (remote lock) and watch-login
 * (wrong-PIN alerts). It deliberately does not ask for wipe: see docs/SECURITY.md.
 */
class AdminReceiver : DeviceAdminReceiver() {

    override fun onEnabled(context: Context, intent: Intent) {
        GuardService.start(context)
    }

    override fun onPasswordFailed(context: Context, intent: Intent, user: UserHandle) {
        val policy = context.getSystemService(DevicePolicyManager::class.java)
        val attempts = try {
            policy?.currentFailedPasswordAttempts ?: 0
        } catch (e: SecurityException) {
            0
        }
        Events.record(context, "failed_unlock", JSONObject().put("attempts", attempts))
    }

    override fun onPasswordSucceeded(context: Context, intent: Intent, user: UserHandle) {
        // Normal unlocks are private and are not reported. Only an unlock during Lost Mode matters.
        if (Prefs(context).mode == Prefs.MODE_LOST) Events.record(context, "unlock_success")
    }

    override fun onDisableRequested(context: Context, intent: Intent): CharSequence {
        val prefs = Prefs(context)
        if (prefs.protectionOn) {
            Events.record(context, "admin_disable_requested")
            DeviceAdmin.lockNow(context)
        }
        return context.getString(R.string.admin_disable_warning)
    }

    override fun onDisabled(context: Context, intent: Intent) {
        if (Prefs(context).protectionOn) Events.record(context, "admin_disabled")
    }
}
