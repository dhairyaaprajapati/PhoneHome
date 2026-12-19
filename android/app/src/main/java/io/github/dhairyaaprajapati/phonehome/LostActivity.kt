package io.github.dhairyaaprajapati.phonehome

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import java.lang.ref.WeakReference

/**
 * Full-screen page shown over the lock screen: the Lost Mode notice (the owner can end it after the
 * owner check) or a one-off message sent from the dashboard.
 */
class LostActivity : Activity() {

    companion object {
        const val EXTRA_MODE = "mode"
        const val MODE_LOST = "lost"
        const val MODE_MESSAGE = "message"
        private const val REQUEST_OWNER = 1

        @Volatile var isVisible = false
            private set

        private var current: WeakReference<LostActivity>? = null

        fun closeIfOpen() {
            val activity = current?.get() ?: return
            activity.runOnUiThread {
                if (activity.mode == MODE_LOST) activity.finish()
            }
        }
    }

    private lateinit var prefs: Prefs
    private var mode = MODE_LOST

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setShowWhenLocked(true)
        setTurnScreenOn(true)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        setContentView(R.layout.activity_lost)
        prefs = Prefs(this)
        current = WeakReference(this)
        render(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        render(intent)
    }

    override fun onResume() {
        super.onResume()
        isVisible = true
        if (mode == MODE_LOST && prefs.mode != Prefs.MODE_LOST) finish()
    }

    override fun onPause() {
        isVisible = false
        super.onPause()
    }

    override fun onDestroy() {
        if (current?.get() === this) current = null
        super.onDestroy()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_OWNER && resultCode == RESULT_OK) endLostMode()
    }

    private fun render(intent: Intent?) {
        mode = if (intent?.getStringExtra(EXTRA_MODE) == MODE_MESSAGE) MODE_MESSAGE else MODE_LOST
        if (mode == MODE_LOST && prefs.mode != Prefs.MODE_LOST) {
            finish()
            return
        }
        val title = findViewById<TextView>(R.id.lost_title)
        val message = findViewById<TextView>(R.id.lost_message)
        val contact = findViewById<TextView>(R.id.lost_contact)
        val owner = findViewById<Button>(R.id.owner_button)
        val close = findViewById<Button>(R.id.close_button)

        val lost = mode == MODE_LOST
        title.setText(if (lost) R.string.lost_title else R.string.message_title)
        val text = if (lost) prefs.lostMessage else prefs.messageText
        message.text = text.ifEmpty { getString(R.string.lost_default_message) }
        val number = if (lost) prefs.lostContact else prefs.messageContact
        contact.text = if (number.isNotEmpty()) getString(R.string.lost_contact, number) else ""
        contact.visibility = if (number.isNotEmpty()) View.VISIBLE else View.GONE
        owner.visibility = if (lost) View.VISIBLE else View.GONE
        close.visibility = if (lost) View.GONE else View.VISIBLE
        owner.setOnClickListener { askOwner() }
        close.setOnClickListener {
            Notifications.cancel(this, Notifications.ID_LOST)
            finish()
        }
    }

    private fun askOwner() {
        if (!OwnerSecret.isSet(this)) {
            AlertDialog.Builder(this)
                .setTitle(R.string.owner_title)
                .setMessage(R.string.no_pattern_lost)
                .setPositiveButton(android.R.string.ok, null)
                .show()
            return
        }
        startActivityForResult(VerifyActivity.confirmIntent(this, getString(R.string.end_lost_mode_reason)), REQUEST_OWNER)
    }

    private fun endLostMode() {
        prefs.suppressLostUntil = System.currentTimeMillis() + 2 * 60_000L
        prefs.mode = Prefs.MODE_NORMAL
        Siren.stop(this)
        Notifications.cancel(this, Notifications.ID_LOST)
        Events.record(this, "lost_mode_cleared")
        GuardService.lostModeEndedLocally()
        Toast.makeText(this, R.string.lost_ended, Toast.LENGTH_LONG).show()
        finish()
    }
}
