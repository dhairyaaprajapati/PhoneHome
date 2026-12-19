package io.github.dhairyaaprajapati.phonehome

import android.content.Context
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * The owner pattern: a second secret, separate from the screen-lock PIN.
 *
 * Someone who has watched you type your PIN still doesn't know it. It is the fallback when your
 * fingerprint or face can't be used (in the dark, with gloves on) and it guards every action that
 * would weaken PhoneHome. Stored only as a salted PBKDF2-HMAC-SHA256 hash; repeated wrong guesses
 * trigger growing lockouts.
 */
object OwnerSecret {
    private const val ITERATIONS = 120_000
    private const val FREE_ATTEMPTS = 4
    const val MIN_DOTS = 5

    sealed class Result {
        object Ok : Result()
        data class Wrong(val attemptsLeft: Int) : Result()
        data class LockedOut(val seconds: Long) : Result()
    }

    /** Dots are numbered 0-8, left to right and top to bottom. */
    fun encode(dots: List<Int>): String = dots.joinToString("-")

    fun isSet(context: Context): Boolean = Prefs(context).ownerSecretHash.isNotEmpty()

    fun set(context: Context, secret: String) {
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val encoder = Base64.getEncoder()
        val prefs = Prefs(context)
        prefs.ownerSecretHash = "pbkdf2-sha256:$ITERATIONS:${encoder.encodeToString(salt)}:${encoder.encodeToString(derive(secret, salt, ITERATIONS))}"
        prefs.secretFailures = 0
        prefs.secretLockedUntil = 0L
    }

    /** Slow on purpose (PBKDF2): call it off the main thread. */
    fun check(context: Context, secret: String): Result {
        val prefs = Prefs(context)
        val stored = prefs.ownerSecretHash
        if (stored.isEmpty()) return Result.Wrong(0)  // no pattern set: nothing can match (fail closed)
        val now = System.currentTimeMillis()
        if (prefs.secretLockedUntil > now) return Result.LockedOut((prefs.secretLockedUntil - now) / 1000 + 1)
        if (matches(secret, stored)) {
            prefs.secretFailures = 0
            return Result.Ok
        }
        val failures = prefs.secretFailures + 1
        prefs.secretFailures = failures
        if (failures > FREE_ATTEMPTS) {
            val lockSeconds = 60L * (1L shl minOf(failures - FREE_ATTEMPTS - 1, 6))  // 1, 2, 4 ... 64 minutes
            prefs.secretLockedUntil = now + lockSeconds * 1000
            return Result.LockedOut(lockSeconds)
        }
        return Result.Wrong(FREE_ATTEMPTS - failures + 1)
    }

    private fun matches(secret: String, stored: String): Boolean {
        val parts = stored.split(":")
        if (parts.size != 4) return false
        val iterations = parts[1].toIntOrNull() ?: return false
        val decoder = Base64.getDecoder()
        return try {
            MessageDigest.isEqual(decoder.decode(parts[3]), derive(secret, decoder.decode(parts[2]), iterations))
        } catch (e: IllegalArgumentException) {
            false
        }
    }

    private fun derive(secret: String, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(secret.toCharArray(), salt, iterations, 256)
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }
}

/** Intruder photos waiting to be uploaded. Device-protected storage, so they survive a reboot. */
object PhotoQueue {
    private const val MAX_FILES = 10

    private fun dir(context: Context): File =
        File(context.applicationContext.createDeviceProtectedStorageContext().filesDir, "pending_photos").apply { mkdirs() }

    fun add(context: Context, eventId: String, jpeg: ByteArray) {
        File(dir(context), "$eventId.jpg").writeBytes(jpeg)
        pending(context).dropLast(MAX_FILES).forEach { it.delete() }  // keep only the newest few
    }

    /** Oldest first. */
    fun pending(context: Context): List<File> =
        dir(context).listFiles()?.filter { it.name.endsWith(".jpg") }?.sortedBy { it.lastModified() } ?: emptyList()
}
