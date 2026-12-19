package io.github.dhairyaaprajapati.phonehome

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

/**
 * The phone's identity: an ECDSA P-256 key pair generated inside the Android Keystore.
 *
 * On a Pixel the private key lives in the Titan M2 security chip (StrongBox); elsewhere in the
 * Trusted Execution Environment. It can sign, but it can never be exported, so even someone with
 * the phone and a copy of the app's files can't impersonate it from another device.
 * The server only ever stores the public key.
 */
object DeviceKey {
    private const val TAG = "PhoneHome"
    private const val ALIAS = "phonehome_device_key_v1"
    private const val KEYSTORE = "AndroidKeyStore"

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    /** Create a fresh key and return where it is stored: "strongbox", "tee", "software" or "unknown". */
    fun create(context: Context): String {
        delete(context)
        val prefs = Prefs(context)
        for (strongBox in listOf(true, false)) {
            try {
                val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setIsStrongBoxBacked(strongBox)
                    .build()
                val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
                generator.initialize(spec)
                generator.generateKeyPair()
                val level = detectLevel(strongBox)
                prefs.keyLevel = level
                return level
            } catch (e: StrongBoxUnavailableException) {
                Log.i(TAG, "No StrongBox on this phone, using the TEE")
            } catch (e: Exception) {
                Log.w(TAG, "Keystore key generation failed (strongBox=$strongBox)", e)
            }
        }
        // Last resort for phones with a broken Keystore: a software key in app-private storage.
        Log.w(TAG, "Falling back to a software key")
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        val pair = generator.generateKeyPair()
        val encoder = Base64.getEncoder()
        prefs.softPrivateKey = encoder.encodeToString(pair.private.encoded)
        prefs.softPublicKey = encoder.encodeToString(pair.public.encoded)
        prefs.keyLevel = "software"
        return "software"
    }

    private fun detectLevel(strongBoxRequested: Boolean): String = try {
        val key = keyStore().getKey(ALIAS, null) as PrivateKey
        val info = KeyFactory.getInstance(key.algorithm, KEYSTORE).getKeySpec(key, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT >= 31) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "tee"
                else -> "unknown"
            }
        } else {
            @Suppress("DEPRECATION")
            val secure = info.isInsideSecureHardware
            if (!secure) "software" else if (strongBoxRequested) "strongbox" else "tee"
        }
    } catch (e: Exception) {
        "unknown"
    }

    private fun usesSoftwareKey(prefs: Prefs): Boolean = prefs.softPrivateKey.isNotEmpty()

    /** Base64 X.509 SubjectPublicKeyInfo, as the server expects. */
    fun publicKeyBase64(context: Context): String {
        val prefs = Prefs(context)
        if (usesSoftwareKey(prefs)) return prefs.softPublicKey
        val certificate = keyStore().getCertificate(ALIAS) ?: throw IllegalStateException("The signing key is missing. Pair again.")
        return Base64.getEncoder().encodeToString(certificate.publicKey.encoded)
    }

    /** ECDSA-SHA256 signature (DER), base64. */
    fun sign(context: Context, data: ByteArray): String {
        val prefs = Prefs(context)
        val key: PrivateKey = if (usesSoftwareKey(prefs)) {
            KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode(prefs.softPrivateKey)))
        } else {
            keyStore().getKey(ALIAS, null) as? PrivateKey ?: throw IllegalStateException("The signing key is missing. Pair again.")
        }
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(key)
        signer.update(data)
        return Base64.getEncoder().encodeToString(signer.sign())
    }

    fun delete(context: Context) {
        try {
            keyStore().deleteEntry(ALIAS)
        } catch (e: Exception) {
            Log.w(TAG, "Couldn't delete the old key", e)
        }
        val prefs = Prefs(context)
        prefs.softPrivateKey = ""
        prefs.softPublicKey = ""
    }
}
