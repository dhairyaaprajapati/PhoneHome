package io.github.dhairyaaprajapati.phonehome

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.view.View
import android.widget.Button
import android.widget.TextView
import org.json.JSONObject

/**
 * The owner check, used by Bank Guard and by every action that would weaken PhoneHome.
 *
 *  1. Fingerprint or face, **strong biometrics only**. The screen-lock PIN is never offered as a
 *     fallback, because the PIN is exactly what a shoulder-surfing thief knows. The match must unlock
 *     a Keystore key ([BiometricKey]) that Android destroys if a new fingerprint or face is added, so
 *     a thief who enrols their own finger with your PIN gets nothing from it.
 *  2. If biometrics fail, can't be used (in the dark, gloves, lockout) or have changed since setup,
 *     the owner pattern: a second secret that is used nowhere else.
 *  3. Three wrong patterns: the phone locks, a front-camera photo is taken (if switched on) and your
 *     dashboard is alerted with the location. Fail closed, always.
 */
class VerifyActivity : Activity() {

    companion object {
        private const val EXTRA_MODE = "mode"
        private const val EXTRA_PACKAGE = "package"
        private const val EXTRA_LABEL = "label"
        private const val MODE_GUARD = "guard"      // in front of a protected app; started by the service
        private const val MODE_CONFIRM = "confirm"  // before a sensitive action in PhoneHome; returns a result
        private const val MODE_SETUP = "setup"      // draw a new owner pattern twice
        private const val MAX_PATTERN_TRIES = 3

        @Volatile var isShowing = false
            private set

        fun guardIntent(context: Context, packageName: String, label: String): Intent =
            Intent(context, VerifyActivity::class.java)
                .putExtra(EXTRA_MODE, MODE_GUARD)
                .putExtra(EXTRA_PACKAGE, packageName)
                .putExtra(EXTRA_LABEL, label)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION)

        /** For startActivityForResult: RESULT_OK means the owner passed the check. */
        fun confirmIntent(context: Context, reason: String): Intent =
            Intent(context, VerifyActivity::class.java).putExtra(EXTRA_MODE, MODE_CONFIRM).putExtra(EXTRA_LABEL, reason)

        /** For startActivityForResult: RESULT_OK means a new pattern was saved. */
        fun setupIntent(context: Context): Intent =
            Intent(context, VerifyActivity::class.java).putExtra(EXTRA_MODE, MODE_SETUP)
    }

    private lateinit var prefs: Prefs
    private lateinit var title: TextView
    private lateinit var subtitle: TextView
    private lateinit var status: TextView
    private lateinit var pattern: PatternView
    private lateinit var biometricButton: Button
    private var mode = MODE_GUARD
    private var packageToGuard = ""
    private var label = ""
    private var patternTries = 0
    private var firstDraw: List<Int>? = null
    private var firstTimeSetup = false
    private var done = false
    private var cancelSignal: CancellationSignal? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setShowWhenLocked(true)  // also used from the Lost Mode page, over the lock screen
        setContentView(R.layout.activity_verify)
        isShowing = true
        prefs = Prefs(this)
        mode = intent.getStringExtra(EXTRA_MODE) ?: MODE_GUARD
        packageToGuard = intent.getStringExtra(EXTRA_PACKAGE) ?: ""
        label = intent.getStringExtra(EXTRA_LABEL) ?: ""
        title = findViewById(R.id.verify_title)
        subtitle = findViewById(R.id.verify_subtitle)
        status = findViewById(R.id.verify_status)
        pattern = findViewById(R.id.pattern)
        biometricButton = findViewById(R.id.biometric_button)
        pattern.onComplete = { dots -> onPattern(dots) }
        biometricButton.setOnClickListener { startBiometric() }
        findViewById<Button>(R.id.cancel_button).setOnClickListener { cancel() }

        when (mode) {
            MODE_SETUP -> {
                firstTimeSetup = !OwnerSecret.isSet(this)
                title.setText(R.string.setup_pattern_title)
                subtitle.text = getString(R.string.setup_pattern_subtitle, OwnerSecret.MIN_DOTS)
                biometricButton.visibility = View.GONE
                showPattern(getString(R.string.setup_pattern_first))
            }
            else -> {
                title.setText(if (mode == MODE_GUARD) R.string.verify_title_guard else R.string.verify_title_confirm)
                subtitle.text = if (mode == MODE_GUARD) getString(R.string.verify_subtitle_guard, label) else label
                val check = BiometricKey.check()
                when {
                    check is BiometricKey.Check.Changed -> biometricsChanged()
                    check is BiometricKey.Check.Ready && BiometricKey.available(this) -> startBiometric()
                    check is BiometricKey.Check.Missing && BiometricKey.available(this) -> {
                        // Fingerprints exist, but the owner hasn't told PhoneHome to trust them yet.
                        biometricButton.visibility = View.GONE
                        showPattern(getString(R.string.verify_pattern_biometric_off))
                    }
                    else -> {
                        biometricButton.visibility = View.GONE
                        showPattern(getString(R.string.verify_draw_pattern))
                    }
                }
            }
        }
    }

    override fun onStop() {
        super.onStop()
        // Pressed Home or switched apps: don't leave the check behind. It comes back when the app is reopened.
        if (mode == MODE_GUARD && !done && !isChangingConfigurations) {
            done = true
            finish()
        }
    }

    override fun onDestroy() {
        cancelSignal?.cancel()
        isShowing = false
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        cancel()
    }

    /** Back or Cancel: in front of a protected app, go to the home screen rather than reveal the app. */
    private fun cancel() {
        if (done) return
        done = true
        cancelSignal?.cancel()
        if (mode == MODE_GUARD) {
            startActivity(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
        setResult(RESULT_CANCELED)
        finish()
    }

    // ------------------------------------------------------------------ biometrics

    /** A fingerprint or face was added (or removed) since setup: biometrics aren't trusted, the pattern is needed. */
    private fun biometricsChanged() {
        BiometricKey.reportChange(this, if (mode == MODE_GUARD) "guard" else "phonehome")
        biometricButton.visibility = View.GONE
        showPattern(getString(R.string.verify_biometrics_changed))
    }

    private fun startBiometric() {
        if (done) return
        if (!BiometricKey.available(this)) {
            showPattern(getString(R.string.verify_no_biometric))
            return
        }
        // Check again: the key may have been destroyed since this screen opened.
        val signature = when (val check = BiometricKey.check()) {
            is BiometricKey.Check.Ready -> check.signature
            is BiometricKey.Check.Changed -> {
                biometricsChanged()
                return
            }
            else -> {
                biometricButton.visibility = View.GONE
                showPattern(getString(R.string.verify_draw_pattern))
                return
            }
        }
        cancelSignal?.cancel()
        val signal = CancellationSignal()
        cancelSignal = signal
        val builder = BiometricPrompt.Builder(this)
            .setTitle(title.text)
            .setSubtitle(subtitle.text)
            .setNegativeButton(getString(R.string.use_pattern), mainExecutor) { _, _ ->
                showPattern(getString(R.string.verify_draw_pattern))
            }
            .setConfirmationRequired(false)
        if (Build.VERSION.SDK_INT >= 30) {
            // Strong biometrics only, and deliberately no device-credential (PIN) fallback.
            builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        }
        try {
            val crypto = BiometricPrompt.CryptoObject(signature)
            builder.build().authenticate(crypto, signal, mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                    // Only a Keystore signature counts: it proves a match with a fingerprint or face that was
                    // enrolled when PhoneHome was set up, not one added later with the PIN.
                    if (BiometricKey.proves(result?.cryptoObject)) {
                        passed()
                    } else if (!done) {
                        showPattern(getString(R.string.verify_biometric_failed))
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                    if (!done) showPattern(getString(R.string.verify_biometric_failed))
                }
            })
        } catch (e: Exception) {
            showPattern(getString(R.string.verify_draw_pattern))
        }
    }

    // ------------------------------------------------------------------ pattern

    private fun showPattern(message: String) {
        if (done) return
        pattern.visibility = View.VISIBLE
        pattern.isEnabled = true
        status.text = message
    }

    private fun onPattern(dots: List<Int>) {
        if (done) return
        if (dots.size < OwnerSecret.MIN_DOTS) {
            status.text = getString(R.string.pattern_too_short, OwnerSecret.MIN_DOTS)
            pattern.showError()
            return
        }
        if (mode == MODE_SETUP) {
            onSetupPattern(dots)
            return
        }
        if (!OwnerSecret.isSet(this)) {
            failed("no_owner_pattern")  // nothing to compare against: fail closed
            return
        }
        pattern.isEnabled = false
        status.setText(R.string.verify_checking)
        val secret = OwnerSecret.encode(dots)
        Thread {
            val result = OwnerSecret.check(this, secret)  // PBKDF2: slow on purpose, so off the main thread
            runOnUiThread { onPatternResult(result) }
        }.start()
    }

    private fun onPatternResult(result: OwnerSecret.Result) {
        if (done) return
        when (result) {
            is OwnerSecret.Result.Ok -> passed()
            is OwnerSecret.Result.Wrong -> {
                patternTries++
                if (patternTries >= MAX_PATTERN_TRIES) {
                    failed("wrong_pattern")
                } else {
                    pattern.showError()
                    pattern.isEnabled = true
                    status.text = getString(R.string.pattern_wrong, MAX_PATTERN_TRIES - patternTries)
                }
            }
            is OwnerSecret.Result.LockedOut -> failed("locked_out")
        }
    }

    private fun onSetupPattern(dots: List<Int>) {
        val first = firstDraw
        if (first == null) {
            firstDraw = dots
            pattern.clear()
            status.setText(R.string.setup_pattern_again)
            return
        }
        if (first != dots) {
            firstDraw = null
            pattern.showError()
            status.setText(R.string.setup_pattern_mismatch)
            return
        }
        pattern.isEnabled = false
        status.setText(R.string.verify_checking)
        val secret = OwnerSecret.encode(dots)
        Thread {
            OwnerSecret.set(this, secret)
            // First-time setup is the one moment the enrolled biometrics are trusted automatically.
            // Later, trusting new ones is an explicit choice in PhoneHome (after this pattern).
            if (firstTimeSetup && BiometricKey.check() is BiometricKey.Check.Missing && BiometricKey.available(this)) {
                BiometricKey.create(this)
            }
            runOnUiThread {
                done = true
                setResult(RESULT_OK)
                finish()
            }
        }.start()
    }

    // ------------------------------------------------------------------ outcomes

    private fun passed() {
        if (done) return
        done = true
        cancelSignal?.cancel()
        GuardSession.grant()
        setResult(RESULT_OK)
        finish()
    }

    /** Fail closed: photo (if allowed), then lock the phone, then tell the dashboard. */
    private fun failed(reason: String) {
        if (done) return
        done = true
        cancelSignal?.cancel()
        pattern.isEnabled = false
        biometricButton.isEnabled = false
        status.setText(R.string.verify_locking)

        val data = JSONObject()
            .put("app", label)
            .put("package", packageToGuard)
            .put("reason", reason)
            .put("context", if (mode == MODE_GUARD) "app" else "phonehome")
        val event = Events.build("guard_failed", data, Locator.lastKnown(this))
        val eventId = event.getString("id")

        fun complete(photoTaken: Boolean) {
            data.put("photo", photoTaken)
            if (prefs.isPaired) prefs.queueEvent(event)
            DeviceAdmin.lockNow(this)
            GuardService.start(this, GuardService.ACTION_FLUSH)
            setResult(RESULT_CANCELED)
            finish()
        }

        val photoAllowed = prefs.intruderPhoto && checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        if (!photoAllowed) {
            complete(false)
            return
        }
        // The photo is taken while this screen is still visible; Android doesn't allow it from the background.
        IntruderCamera.capture(this) { jpeg ->
            if (jpeg != null) PhotoQueue.add(this, eventId, jpeg)
            runOnUiThread { complete(jpeg != null) }
        }
    }
}
