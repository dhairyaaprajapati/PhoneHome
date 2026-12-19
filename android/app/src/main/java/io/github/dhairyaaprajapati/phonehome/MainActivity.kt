package io.github.dhairyaaprajapati.phonehome

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.app.admin.DevicePolicyManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.format.DateUtils
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import org.json.JSONObject

/**
 * Setup and status screen: pair with the server, grant permissions, set the owner pattern, configure
 * Bank Guard. Anything that would weaken protection (turning things off, removing protected apps,
 * stopping protection, unpairing) needs the owner check first.
 */
class MainActivity : Activity() {

    private lateinit var prefs: Prefs
    private val handler = Handler(Looper.getMainLooper())
    private var checklistKey = ""
    private var pendingOwnerAction: (() -> Unit)? = null
    private var enablePhotoAfterPermission = false
    private val ticker = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 5_000)
        }
    }

    private class Step(val label: Int, val help: Int, val done: Boolean, val optional: Boolean, val action: () -> Unit)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        prefs = Prefs(this)
        view<EditText>(R.id.device_name).setText(defaultName())
        view<Button>(R.id.pair_button).setOnClickListener { pair() }
        view<Button>(R.id.protection_button).setOnClickListener { toggleProtection() }
        view<Button>(R.id.set_pattern).setOnClickListener { setPattern() }
        view<Button>(R.id.trust_biometrics).setOnClickListener { trustBiometrics() }
        view<Button>(R.id.guard_button).setOnClickListener { toggleBankGuard() }
        view<Button>(R.id.apps_button).setOnClickListener { chooseApps() }
        view<Button>(R.id.system_button).setOnClickListener { toggleSystemApps() }
        view<Button>(R.id.photo_button).setOnClickListener { togglePhoto() }
        view<Button>(R.id.test_siren).setOnClickListener { Siren.start(this, 3) }
        view<Button>(R.id.unpair_button).setOnClickListener { unpair() }
    }

    override fun onResume() {
        super.onResume()
        checklistKey = ""
        handler.post(ticker)
        if (prefs.protectionOn) GuardService.start(this, fromForeground = true)
        GuardService.settingsChanged()  // a permission may have just been granted in Settings
    }

    override fun onPause() {
        handler.removeCallbacks(ticker)
        super.onPause()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQUEST_CAMERA && enablePhotoAfterPermission && Permissions.camera(this)) {
            prefs.intruderPhoto = true
        }
        enablePhotoAfterPermission = false
        refresh()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQUEST_OWNER -> {
                val action = pendingOwnerAction
                pendingOwnerAction = null
                if (resultCode == RESULT_OK) action?.invoke()
            }
            REQUEST_SETUP -> if (resultCode == RESULT_OK) toast(getString(R.string.pattern_saved))
        }
        refresh()
    }

    private fun <T : View> view(id: Int): T = findViewById(id)

    // ------------------------------------------------------------------ rendering

    private fun refresh() {
        val paired = prefs.isPaired
        view<View>(R.id.pair_section).visibility = if (paired) View.GONE else View.VISIBLE
        view<View>(R.id.setup_section).visibility = if (paired) View.VISIBLE else View.GONE
        val title = view<TextView>(R.id.status_title)
        val detail = view<TextView>(R.id.status_detail)
        when {
            !paired -> {
                title.setText(R.string.status_unpaired)
                detail.setText(R.string.status_unpaired_detail)
            }
            prefs.mode == Prefs.MODE_LOST -> {
                title.setText(R.string.status_lost)
                detail.text = prefs.lostMessage
            }
            prefs.protectionOn && GuardService.isRunning -> {
                title.setText(R.string.status_on)
                detail.text = contactText()
            }
            prefs.protectionOn -> {
                title.setText(R.string.status_starting)
                detail.setText(R.string.status_starting_detail)
            }
            else -> {
                title.setText(R.string.status_off)
                detail.setText(R.string.status_off_detail)
            }
        }
        if (!paired) return
        renderChecklist()

        val patternSet = OwnerSecret.isSet(this)
        view<TextView>(R.id.pattern_summary).setText(if (patternSet) R.string.pattern_is_set else R.string.pattern_not_set)
        view<Button>(R.id.set_pattern).setText(if (patternSet) R.string.change_pattern else R.string.set_pattern)
        renderBiometrics(patternSet)

        val count = prefs.protectedPackages.size
        view<TextView>(R.id.guard_summary).text = when {
            !prefs.bankGuardOn -> getString(R.string.guard_off_summary)
            !prefs.protectionOn -> getString(R.string.guard_needs_protection)
            !Permissions.usageAccess(this) || !Permissions.overlay(this) -> getString(R.string.guard_missing_permission)
            else -> resources.getQuantityString(R.plurals.guard_on_summary, count, count)
        }
        view<Button>(R.id.guard_button).setText(if (prefs.bankGuardOn) R.string.guard_turn_off else R.string.guard_turn_on)
        view<Button>(R.id.apps_button).text = resources.getQuantityString(R.plurals.apps_button, count, count)
        view<Button>(R.id.system_button).setText(if (prefs.guardSystemApps) R.string.system_apps_off else R.string.system_apps_on)
        view<Button>(R.id.photo_button).setText(if (prefs.intruderPhoto) R.string.photo_turn_off else R.string.photo_turn_on)

        view<Button>(R.id.protection_button).setText(if (prefs.protectionOn) R.string.stop_protection else R.string.start_protection)
        view<TextView>(R.id.server_info).text = getString(
            R.string.server_info,
            prefs.serverUrl,
            prefs.serverFingerprint,
            prefs.deviceFingerprint,
            keyLevelName(prefs.keyLevel),
            prefs.pendingEventCount(),
        )
    }

    private fun contactText(): String {
        if (prefs.lastError.isNotEmpty()) return getString(R.string.contact_problem, prefs.lastError)
        if (prefs.lastContact == 0L) return getString(R.string.contact_waiting)
        val ago = DateUtils.getRelativeTimeSpanString(prefs.lastContact, System.currentTimeMillis(), DateUtils.SECOND_IN_MILLIS)
        return getString(R.string.contact_ok, ago)
    }

    private fun keyLevelName(level: String): String = getString(
        when (level) {
            "strongbox" -> R.string.key_strongbox
            "tee" -> R.string.key_tee
            "software" -> R.string.key_software
            else -> R.string.key_unknown
        },
    )

    private fun steps(): List<Step> = listOf(
        Step(R.string.step_location, R.string.step_location_help, Permissions.preciseLocation(this), false) { requestLocation() },
        Step(R.string.step_background, R.string.step_background_help, Permissions.backgroundLocation(this), false) { requestBackgroundLocation() },
        Step(R.string.step_notifications, R.string.step_notifications_help, Permissions.notifications(this), false) { requestNotifications() },
        Step(R.string.step_admin, R.string.step_admin_help, Permissions.admin(this), false) { requestAdmin() },
        Step(R.string.step_battery, R.string.step_battery_help, Permissions.batteryExempt(this), false) { requestBatteryExemption() },
        Step(R.string.step_usage, R.string.step_usage_help, Permissions.usageAccess(this), false) { openSettings(Settings.ACTION_USAGE_ACCESS_SETTINGS) },
        Step(R.string.step_overlay, R.string.step_overlay_help, Permissions.overlay(this), false) {
            openSettings(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, withPackage = true)
        },
        Step(R.string.step_fullscreen, R.string.step_fullscreen_help, Permissions.fullScreen(this), true) { requestFullScreen() },
        Step(R.string.step_camera, R.string.step_camera_help, Permissions.camera(this), true) {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQUEST_CAMERA)
        },
    )

    private fun renderChecklist() {
        val steps = steps()
        val key = steps.joinToString("") { if (it.done) "1" else "0" }
        if (key == checklistKey) return  // rebuild only when something changed
        checklistKey = key
        val list = view<LinearLayout>(R.id.checklist)
        list.removeAllViews()
        for (step in steps) {
            val row = layoutInflater.inflate(R.layout.row_step, list, false)
            row.findViewById<TextView>(R.id.step_label).setText(step.label)
            row.findViewById<TextView>(R.id.step_help).setText(step.help)
            val button = row.findViewById<Button>(R.id.step_button)
            if (step.done) {
                button.setText(R.string.done)
                button.isEnabled = false
            } else {
                button.setText(if (step.optional) R.string.allow_optional else R.string.allow)
                button.isEnabled = true
                button.setOnClickListener { step.action() }
            }
            list.addView(row)
        }
    }

    // ------------------------------------------------------------------ pairing

    private fun pair() {
        val url = view<EditText>(R.id.server_url).text.toString().trim()
        val code = view<EditText>(R.id.pairing_code).text.toString().filter { it.isDigit() }
        val name = view<EditText>(R.id.device_name).text.toString().trim().ifEmpty { defaultName() }
        if (url.isEmpty() || code.length != 6) {
            toast(getString(R.string.pair_missing))
            return
        }
        val button = view<Button>(R.id.pair_button)
        button.isEnabled = false
        button.setText(R.string.pairing)
        Thread {
            val outcome = try {
                Result.success(Api(this).pair(url, code, name))
            } catch (e: Exception) {
                Result.failure<Api.PairResult>(e)
            }
            runOnUiThread {
                button.isEnabled = true
                button.setText(R.string.pair)
                outcome.onSuccess { result ->
                    AlertDialog.Builder(this)
                        .setTitle(R.string.paired_title)
                        .setMessage(getString(R.string.paired_message, result.serverFingerprint, keyLevelName(result.keyLevel)))
                        .setPositiveButton(android.R.string.ok, null)
                        .show()
                }
                outcome.onFailure { error ->
                    AlertDialog.Builder(this)
                        .setTitle(R.string.pair_failed)
                        .setMessage(error.message ?: error.javaClass.simpleName)
                        .setPositiveButton(android.R.string.ok, null)
                        .show()
                }
                checklistKey = ""
                refresh()
            }
        }.start()
    }

    private fun defaultName(): String =
        Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME)?.takeIf { it.isNotBlank() } ?: Build.MODEL

    // ------------------------------------------------------------------ permissions

    private fun requestLocation() {
        requestPermissions(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION), REQUEST_LOCATION)
    }

    private fun requestBackgroundLocation() {
        if (!Permissions.preciseLocation(this)) {
            toast(getString(R.string.need_location_first))
            return
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.step_background)
            .setMessage(R.string.background_explain)
            .setPositiveButton(R.string.continue_label) { _, _ ->
                requestPermissions(arrayOf(Manifest.permission.ACCESS_BACKGROUND_LOCATION), REQUEST_BACKGROUND)
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun requestNotifications() {
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
        } else {
            startSafely(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
        }
    }

    private fun requestAdmin() {
        val intent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
            .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, Permissions.adminComponent(this))
            .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, getString(R.string.admin_explain))
        startSafely(intent)
    }

    @SuppressLint("BatteryLife")
    private fun requestBatteryExemption() {
        startSafely(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
    }

    private fun requestFullScreen() {
        if (Build.VERSION.SDK_INT >= 34) {
            startSafely(Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT, Uri.parse("package:$packageName")))
        }
    }

    private fun openSettings(action: String, withPackage: Boolean = false) {
        startSafely(if (withPackage) Intent(action, Uri.parse("package:$packageName")) else Intent(action))
    }

    private fun startSafely(intent: Intent) {
        try {
            startActivity(intent)
        } catch (e: Exception) {
            startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
        }
    }

    // ------------------------------------------------------------------ owner check

    /** Run [action] only after the owner check passes. Without an owner pattern, warn and let it through. */
    private fun withOwnerCheck(reason: Int, action: () -> Unit) {
        if (!OwnerSecret.isSet(this)) {
            AlertDialog.Builder(this)
                .setTitle(reason)
                .setMessage(R.string.no_pattern_warning)
                .setPositiveButton(R.string.continue_label) { _, _ -> action() }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
            return
        }
        pendingOwnerAction = action
        startActivityForResult(VerifyActivity.confirmIntent(this, getString(reason)), REQUEST_OWNER)
    }

    // ------------------------------------------------------------------ fingerprint and face

    private fun renderBiometrics(patternSet: Boolean) {
        val check = BiometricKey.check()
        val enrolled = BiometricKey.available(this)
        if (check is BiometricKey.Check.Changed) BiometricKey.reportChange(this, "app")
        view<TextView>(R.id.biometric_summary).setText(
            when {
                check is BiometricKey.Check.Changed -> R.string.biometric_summary_changed
                check is BiometricKey.Check.Ready -> R.string.biometric_summary_ready
                !enrolled -> R.string.biometric_summary_none
                check is BiometricKey.Check.Missing -> R.string.biometric_summary_missing
                else -> R.string.biometric_summary_unavailable
            },
        )
        val button = view<Button>(R.id.trust_biometrics)
        val offer = patternSet && enrolled && (check is BiometricKey.Check.Changed || check is BiometricKey.Check.Missing)
        button.visibility = if (offer) View.VISIBLE else View.GONE
        button.setText(if (check is BiometricKey.Check.Changed) R.string.biometric_trust else R.string.biometric_enable)
    }

    /** Trusting the enrolled biometrics is an explicit choice, after a warning and the owner pattern. */
    private fun trustBiometrics() {
        val afterChange = BiometricKey.check() is BiometricKey.Check.Changed
        AlertDialog.Builder(this)
            .setTitle(R.string.reason_trust_biometrics)
            .setMessage(R.string.biometric_trust_warning)
            .setPositiveButton(R.string.continue_label) { _, _ ->
                withOwnerCheck(R.string.reason_trust_biometrics) {
                    Thread {
                        val created = BiometricKey.create(this)
                        if (created && afterChange) {
                            Events.record(this, "biometrics_trusted", JSONObject().put("after_change", true))
                        }
                        runOnUiThread {
                            toast(getString(if (created) R.string.biometric_enabled_toast else R.string.biometric_enable_failed))
                            refresh()
                        }
                    }.start()
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun setPattern() {
        if (OwnerSecret.isSet(this)) {
            withOwnerCheck(R.string.reason_change_pattern) { startActivityForResult(VerifyActivity.setupIntent(this), REQUEST_SETUP) }
        } else {
            startActivityForResult(VerifyActivity.setupIntent(this), REQUEST_SETUP)
        }
    }

    // ------------------------------------------------------------------ protection

    private fun toggleProtection() {
        if (!prefs.protectionOn) {
            if (!Permissions.location(this)) {
                toast(getString(R.string.need_location_first))
                return
            }
            prefs.protectionOn = true
            GuardService.start(this, fromForeground = true)
            Watchdog.schedule(this)
            refresh()
            return
        }
        withOwnerCheck(R.string.reason_stop_protection) {
            Thread {
                GuardService.sendNow(this, "protection_stopped")
                runOnUiThread {
                    prefs.protectionOn = false
                    prefs.mode = Prefs.MODE_NORMAL
                    GuardService.stop(this)
                    Watchdog.cancel(this)
                    refresh()
                }
            }.start()
        }
    }

    private fun unpair() {
        withOwnerCheck(R.string.reason_unpair) {
            Thread {
                if (prefs.protectionOn) GuardService.sendNow(this, "protection_stopped")
                runOnUiThread {
                    GuardService.stop(this)
                    Watchdog.cancel(this)
                    DeviceAdmin.remove(this)
                    DeviceKey.delete(this)
                    prefs.clearPairing()
                    checklistKey = ""
                    refresh()
                }
            }.start()
        }
    }

    // ------------------------------------------------------------------ Bank Guard

    private fun toggleBankGuard() {
        if (prefs.bankGuardOn) {
            withOwnerCheck(R.string.reason_guard_off) {
                prefs.bankGuardOn = false
                GuardService.settingsChanged()
                refresh()
            }
            return
        }
        val missing = when {
            !OwnerSecret.isSet(this) -> R.string.guard_needs_pattern
            !Permissions.usageAccess(this) -> R.string.guard_needs_usage
            !Permissions.overlay(this) -> R.string.guard_needs_overlay
            !Permissions.admin(this) -> R.string.guard_needs_admin
            prefs.protectedPackages.isEmpty() -> R.string.guard_needs_apps
            else -> 0
        }
        if (missing != 0) {
            AlertDialog.Builder(this)
                .setTitle(R.string.section_guard)
                .setMessage(missing)
                .setPositiveButton(android.R.string.ok, null)
                .show()
            return
        }
        prefs.bankGuardOn = true
        GuardService.settingsChanged()
        refresh()
        toast(getString(R.string.guard_on_toast))
    }

    private fun toggleSystemApps() {
        if (prefs.guardSystemApps) {
            withOwnerCheck(R.string.reason_system_apps_off) {
                prefs.guardSystemApps = false
                refresh()
            }
        } else {
            prefs.guardSystemApps = true
            refresh()
        }
    }

    private fun togglePhoto() {
        if (prefs.intruderPhoto) {
            withOwnerCheck(R.string.reason_photo_off) {
                prefs.intruderPhoto = false
                refresh()
            }
            return
        }
        if (!Permissions.camera(this)) {
            enablePhotoAfterPermission = true
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQUEST_CAMERA)
            return
        }
        prefs.intruderPhoto = true
        refresh()
    }

    @Suppress("DEPRECATION")
    private fun chooseApps() {
        val pm = packageManager
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val apps = pm.queryIntentActivities(launcher, 0)
            .map { it.activityInfo.packageName to it.loadLabel(pm).toString() }
            .filter { it.first != packageName && it.first !in AppWatcher.SYSTEM_APPS }
            .distinctBy { it.first }
            .sortedBy { it.second.lowercase() }
        val selected = prefs.protectedPackages.toMutableSet()
        val labels: Array<CharSequence> = apps.map<Pair<String, String>, CharSequence> { it.second }.toTypedArray()
        val checked = BooleanArray(apps.size) { apps[it].first in selected }
        AlertDialog.Builder(this)
            .setTitle(R.string.choose_apps_title)
            .setMultiChoiceItems(labels, checked) { _, which, isChecked ->
                if (isChecked) selected.add(apps[which].first) else selected.remove(apps[which].first)
            }
            .setPositiveButton(R.string.save) { _, _ ->
                val removed = prefs.protectedPackages - selected
                val save = {
                    prefs.protectedPackages = selected
                    GuardService.settingsChanged()
                    refresh()
                }
                // Removing an app weakens protection, so it needs the owner check; adding one doesn't.
                if (removed.isNotEmpty()) withOwnerCheck(R.string.reason_remove_apps) { save() } else save()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun toast(text: String) {
        Toast.makeText(this, text, Toast.LENGTH_LONG).show()
    }

    companion object {
        private const val REQUEST_LOCATION = 1
        private const val REQUEST_BACKGROUND = 2
        private const val REQUEST_NOTIFICATIONS = 3
        private const val REQUEST_CAMERA = 4
        private const val REQUEST_OWNER = 10
        private const val REQUEST_SETUP = 11
    }
}
