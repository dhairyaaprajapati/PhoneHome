package io.github.dhairyaaprajapati.phonehome

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.UnrecoverableKeyException
import java.security.spec.ECGenParameterSpec
import org.json.JSONObject

/**
 * Ties the fingerprint/face check to the biometrics that were enrolled when you set PhoneHome up.
 *
 * Someone who knows your screen-lock PIN can add their own fingerprint in Settings. A plain
 * BiometricPrompt would then accept their finger. So Bank Guard instead asks the Keystore to unlock
 * a signing key that:
 *  - can only be used straight after a strong biometric match (no PIN, no timeout window), and
 *  - Android destroys for good the moment a new fingerprint or face is added, or the biometrics or
 *    the screen lock are removed.
 *
 * A destroyed key is also an alarm: the protection service checks it in the background and tells
 * your dashboard, and the owner check falls back to your owner pattern until you confirm, inside
 * PhoneHome, that the new fingerprint is yours.
 */
object BiometricKey {
    private const val TAG = "PhoneHome"
    private const val ALIAS = "phonehome_biometric_key_v1"
    private const val KEYSTORE = "AndroidKeyStore"

    sealed class Check(val label: String) {
        /** Usable: pass this signature to BiometricPrompt as a CryptoObject. */
        class Ready(val signature: Signature) : Check("ready")
        /** Biometrics or the screen lock changed since the key was made. */
        object Changed : Check("changed")
        /** No key yet (no fingerprint was set up, or the owner hasn't confirmed the current ones). */
        object Missing : Check("missing")
        /** The Keystore couldn't be used. Fall back to the owner pattern, quietly. */
        object Unavailable : Check("unavailable")
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    /** A strong (Class 3) fingerprint or face is enrolled and usable right now. */
    fun available(context: Context): Boolean {
        val manager = context.getSystemService(BiometricManager::class.java) ?: return false
        return if (Build.VERSION.SDK_INT >= 30) {
            manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
        } else {
            legacyCanAuthenticate(manager)
        }
    }

    @Suppress("DEPRECATION")
    private fun legacyCanAuthenticate(manager: BiometricManager): Boolean =
        manager.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS

    fun check(): Check {
        val store = try {
            keyStore()
        } catch (e: Exception) {
            Log.w(TAG, "Keystore unavailable", e)
            return Check.Unavailable
        }
        val exists = try {
            store.containsAlias(ALIAS)
        } catch (e: Exception) {
            return Check.Unavailable
        }
        if (!exists) return Check.Missing
        return try {
            val key = store.getKey(ALIAS, null) as? PrivateKey ?: return Check.Unavailable
            val signature = Signature.getInstance("SHA256withECDSA")
            signature.initSign(key)  // a per-use key initialises without a match; signing needs the prompt
            Check.Ready(signature)
        } catch (e: KeyPermanentlyInvalidatedException) {
            Check.Changed
        } catch (e: UnrecoverableKeyException) {
            // Android 12+ can refuse to even load an invalidated key.
            if (mentionsInvalidation(e)) Check.Changed else Check.Unavailable
        } catch (e: Exception) {
            Log.w(TAG, "Biometric key check failed", e)
            if (mentionsInvalidation(e)) Check.Changed else Check.Unavailable
        }
    }

    private fun mentionsInvalidation(error: Throwable): Boolean {
        var cause: Throwable? = error
        var depth = 0
        while (cause != null && depth < 6) {
            if (cause is KeyPermanentlyInvalidatedException) return true
            if (cause.message?.contains("invalidated", ignoreCase = true) == true) return true
            cause = cause.cause
            depth++
        }
        return false
    }

    /**
     * Make a new key that trusts the biometrics enrolled right now. Only call this after the owner
     * pattern has been checked, or when the owner sets up the pattern for the first time.
     * Returns false if no strong biometric is enrolled (Android refuses such a key then).
     */
    fun create(context: Context): Boolean {
        delete()
        for (strongBox in listOf(true, false)) {
            try {
                val builder = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setUserAuthenticationRequired(true)
                    .setInvalidatedByBiometricEnrollment(true)
                    .setIsStrongBoxBacked(strongBox)
                if (Build.VERSION.SDK_INT >= 30) {
                    builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                } else {
                    requireEveryUse(builder)
                }
                val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
                generator.initialize(builder.build())
                generator.generateKeyPair()
                Prefs(context).biometricChangeReported = false
                return true
            } catch (e: StrongBoxUnavailableException) {
                Log.i(TAG, "No StrongBox for the biometric key, using the TEE")
            } catch (e: Exception) {
                Log.w(TAG, "Couldn't create the biometric key (strongBox=$strongBox)", e)
            }
        }
        return false
    }

    /** Android 10: validity -1 means "a fresh strong biometric for every single use". */
    @Suppress("DEPRECATION")
    private fun requireEveryUse(builder: KeyGenParameterSpec.Builder) {
        builder.setUserAuthenticationValidityDurationSeconds(-1)
    }

    /** True only if the Keystore let us sign, which it does only after a match with an enrolled-at-setup biometric. */
    fun proves(crypto: BiometricPrompt.CryptoObject?): Boolean {
        val signature = crypto?.signature ?: return false
        return try {
            signature.update(ByteArray(32).also { SecureRandom().nextBytes(it) })
            signature.sign().isNotEmpty()
        } catch (e: Exception) {
            Log.w(TAG, "Biometric-bound signature failed", e)
            false
        }
    }

    /** Tell the dashboard once per change. The flag resets when the owner trusts the new biometrics. */
    fun reportChange(context: Context, source: String) {
        val prefs = Prefs(context)
        if (prefs.biometricChangeReported || !prefs.isPaired || !prefs.protectionOn) return
        prefs.biometricChangeReported = true
        Events.record(context, "biometrics_changed", JSONObject().put("source", source))
    }

    fun delete() {
        try {
            keyStore().deleteEntry(ALIAS)
        } catch (e: Exception) {
            Log.w(TAG, "Couldn't delete the biometric key", e)
        }
    }
}
