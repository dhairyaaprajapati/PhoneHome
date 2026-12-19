package io.github.dhairyaaprajapati.phonehome

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioTrack
import android.os.SystemClock
import android.os.VibrationEffect
import android.os.Vibrator
import android.util.Log
import kotlin.math.PI
import kotlin.math.max
import kotlin.math.sin

/**
 * A loud rising-and-falling siren, generated in code (no sound file) and played on the ALARM stream
 * at full volume, so it sounds even when the phone is on silent or vibrate.
 */
object Siren {
    private const val TAG = "PhoneHome"
    private const val SAMPLE_RATE = 22_050

    // Each start() gets a new generation; an older player thread stops as soon as it sees a newer one.
    @Volatile private var generation = 0
    @Volatile private var playing = false
    private var savedVolume = -1
    private var appContext: Context? = null

    val isPlaying: Boolean get() = playing

    @Synchronized
    fun start(context: Context, seconds: Int) {
        stopLocked()
        val app = context.applicationContext
        appContext = app
        val audio = app.getSystemService(AudioManager::class.java)
        if (audio != null) {
            savedVolume = audio.getStreamVolume(AudioManager.STREAM_ALARM)
            try {
                audio.setStreamVolume(AudioManager.STREAM_ALARM, audio.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0)
            } catch (e: SecurityException) {
                Log.w(TAG, "Couldn't raise the alarm volume", e)
            }
        }
        try {
            app.getSystemService(Vibrator::class.java)?.vibrate(VibrationEffect.createWaveform(longArrayOf(0, 700, 300), 0))
        } catch (e: Exception) {
            Log.w(TAG, "Vibration failed", e)
        }
        val myGeneration = ++generation
        playing = true
        val endAt = SystemClock.elapsedRealtime() + seconds * 1000L
        Thread({ play(endAt, myGeneration) }, "phonehome-siren").start()
    }

    private fun play(endAt: Long, myGeneration: Int) {
        var track: AudioTrack? = null
        try {
            val minBuffer = AudioTrack.getMinBufferSize(SAMPLE_RATE, AudioFormat.CHANNEL_OUT_MONO, AudioFormat.ENCODING_PCM_16BIT)
            val player = AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_ALARM)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build(),
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setSampleRate(SAMPLE_RATE)
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build(),
                )
                .setBufferSizeInBytes(max(minBuffer, SAMPLE_RATE))
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build()
            track = player
            player.play()
            val chunk = ShortArray(SAMPLE_RATE / 10)  // 100 ms at a time, so stopping is quick
            var phase = 0.0
            var t = 0.0
            while (generation == myGeneration && SystemClock.elapsedRealtime() < endAt) {
                for (i in chunk.indices) {
                    // Sweep 650 Hz -> 1650 Hz and back every 1.2 seconds.
                    val position = (t % 1.2) / 1.2
                    val frequency = 650.0 + 1000.0 * (if (position < 0.5) position * 2 else (1 - position) * 2)
                    phase += 2 * PI * frequency / SAMPLE_RATE
                    if (phase > 2 * PI) phase -= 2 * PI
                    chunk[i] = (sin(phase) * Short.MAX_VALUE * 0.9).toInt().toShort()
                    t += 1.0 / SAMPLE_RATE
                }
                player.write(chunk, 0, chunk.size)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Siren failed", e)
        } finally {
            try {
                track?.stop()
            } catch (e: Exception) {
                Log.w(TAG, "AudioTrack.stop failed", e)
            }
            track?.release()
            finishedNaturally(myGeneration)
        }
    }

    @Synchronized
    private fun finishedNaturally(myGeneration: Int) {
        if (myGeneration != generation) return  // stopped or replaced: already tidied up
        playing = false
        restore()
    }

    @Synchronized
    fun stop(context: Context) {
        if (appContext == null) appContext = context.applicationContext
        stopLocked()
    }

    private fun stopLocked() {
        generation++
        playing = false
        restore()
    }

    private fun restore() {
        val app = appContext ?: return
        if (savedVolume >= 0) {
            try {
                app.getSystemService(AudioManager::class.java)?.setStreamVolume(AudioManager.STREAM_ALARM, savedVolume, 0)
            } catch (e: SecurityException) {
                Log.w(TAG, "Couldn't restore the alarm volume", e)
            }
            savedVolume = -1
        }
        app.getSystemService(Vibrator::class.java)?.cancel()
    }
}
