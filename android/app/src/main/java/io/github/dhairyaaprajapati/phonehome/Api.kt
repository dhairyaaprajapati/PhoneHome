package io.github.dhairyaaprajapati.phonehome

import android.content.Context
import android.os.Build
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import org.json.JSONObject

class ApiException(message: String, val status: Int = 0) : Exception(message)

/**
 * Talks to the PhoneHome server. See docs/PROTOCOL.md.
 *
 *  - Every request is signed with the phone's Keystore key, with a timestamp and a random nonce
 *    (so it can't be tampered with or replayed).
 *  - Every reply must carry the server's signature over the reply body and *our* nonce, checked
 *    against the server key pinned at pairing. Unsigned or badly signed replies are ignored, so a
 *    network attacker can't switch off Lost Mode or send fake commands, even with a rogue certificate.
 *  - Redirects are never followed.
 */
class Api(context: Context) {
    private val context = context.applicationContext
    private val prefs = Prefs(this.context)
    private val random = SecureRandom()

    class Response(val status: Int, val body: ByteArray, val signature: String?, val nonce: String)

    data class PairResult(val deviceId: String, val serverFingerprint: String, val deviceFingerprint: String, val keyLevel: String, val config: JSONObject?)

    /** Enrol this phone with a 6-digit code from the dashboard. Creates a brand-new key. */
    fun pair(serverUrl: String, code: String, name: String): PairResult {
        val base = normalizeUrl(serverUrl)
        val level = DeviceKey.create(context)
        val body = JSONObject()
            .put("code", code)
            .put("public_key", DeviceKey.publicKeyBase64(context))
            .put("name", name)
            .put("model", "${Build.MANUFACTURER} ${Build.MODEL}")
            .put("os_version", "Android ${Build.VERSION.RELEASE}")
            .put("app_version", BuildConfig.VERSION_NAME)
            .put("key_level", level)
            .toString().toByteArray(Charsets.UTF_8)
        val response = post(base, "/api/device/pair", PAIRING_ID, body, CONNECT_TIMEOUT, 20_000)
        if (response.status != 200) throw ApiException(errorDetail(response), response.status)
        val json = JSONObject(String(response.body, Charsets.UTF_8))
        val deviceId = json.getString("device_id")
        val serverKey = json.getString("server_public_key")
        verify(response, deviceId, serverKey)  // proves our signature check agrees with the server before we rely on it
        prefs.serverUrl = base
        prefs.deviceId = deviceId
        prefs.serverPublicKey = serverKey
        prefs.serverFingerprint = json.optString("server_fingerprint")
        prefs.deviceFingerprint = json.optString("device_fingerprint")
        return PairResult(deviceId, prefs.serverFingerprint, prefs.deviceFingerprint, level, json.optJSONObject("config"))
    }

    /** Heartbeat: status, location, queued events and command results. Returns the server's reply. */
    fun checkin(payload: JSONObject, quick: Boolean = false): JSONObject {
        val body = payload.toString().toByteArray(Charsets.UTF_8)
        val response = if (quick) {
            post(prefs.serverUrl, "/api/device/checkin", prefs.deviceId, body, 2_500, 3_500)
        } else {
            post(prefs.serverUrl, "/api/device/checkin", prefs.deviceId, body, CONNECT_TIMEOUT, 30_000)
        }
        return verify(response, prefs.deviceId, prefs.serverPublicKey)
    }

    /** Long-poll for commands. Returns null if the server ended the wait without a reply. */
    fun poll(waitSeconds: Int): JSONObject? {
        val body = JSONObject().put("wait", waitSeconds).toString().toByteArray(Charsets.UTF_8)
        val response = post(prefs.serverUrl, "/api/device/poll", prefs.deviceId, body, CONNECT_TIMEOUT, (waitSeconds + 25) * 1000)
        if (response.status == 204) return null
        return verify(response, prefs.deviceId, prefs.serverPublicKey)
    }

    /** Intruder photo for a reported event. The event id is in the signed path, so it can't be re-attached elsewhere. */
    fun uploadPhoto(eventId: String, jpeg: ByteArray) {
        val response = post(prefs.serverUrl, "/api/device/photo/$eventId", prefs.deviceId, jpeg, CONNECT_TIMEOUT, 60_000, "image/jpeg")
        verify(response, prefs.deviceId, prefs.serverPublicKey)
    }

    private fun post(
        base: String,
        path: String,
        deviceId: String,
        body: ByteArray,
        connectTimeout: Int,
        readTimeout: Int,
        contentType: String = "application/json",
    ): Response {
        if (base.isEmpty()) throw ApiException("Not paired with a server yet")
        val timestamp = (System.currentTimeMillis() / 1000).toString()
        val nonce = ByteArray(16).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val canonical = listOf("PH1-REQ", "POST", path, deviceId, timestamp, nonce, sha256Hex(body)).joinToString("\n")
        val signature = DeviceKey.sign(context, canonical.toByteArray(Charsets.UTF_8))

        val connection = URL(base + path).openConnection() as HttpURLConnection
        try {
            connection.requestMethod = "POST"
            connection.instanceFollowRedirects = false
            connection.connectTimeout = connectTimeout
            connection.readTimeout = readTimeout
            connection.useCaches = false
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", contentType)
            connection.setRequestProperty("User-Agent", "PhoneHome/${BuildConfig.VERSION_NAME} (Android ${Build.VERSION.RELEASE})")
            connection.setRequestProperty("X-PH-Device", deviceId)
            connection.setRequestProperty("X-PH-Timestamp", timestamp)
            connection.setRequestProperty("X-PH-Nonce", nonce)
            connection.setRequestProperty("X-PH-Signature", signature)
            connection.setFixedLengthStreamingMode(body.size)
            connection.outputStream.use { it.write(body) }
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val bytes = stream?.use { it.readBytes() } ?: ByteArray(0)
            return Response(status, bytes, connection.getHeaderField("X-PH-Signature"), nonce)
        } finally {
            connection.disconnect()
        }
    }

    private fun verify(response: Response, deviceId: String, serverKeyBase64: String): JSONObject {
        if (response.status != 200) throw ApiException(errorDetail(response), response.status)
        val signature = response.signature ?: throw ApiException("The server's reply wasn't signed. Ignoring it.")
        val canonical = listOf("PH1-RES", deviceId, response.nonce, sha256Hex(response.body)).joinToString("\n")
        val valid = try {
            val decoder = Base64.getDecoder()
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(decoder.decode(serverKeyBase64)))
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(key)
            verifier.update(canonical.toByteArray(Charsets.UTF_8))
            verifier.verify(decoder.decode(signature))
        } catch (e: Exception) {
            false
        }
        if (!valid) throw ApiException("The server's reply had a bad signature. Ignoring it.")
        return JSONObject(String(response.body, Charsets.UTF_8))
    }

    private fun errorDetail(response: Response): String {
        val text = String(response.body, Charsets.UTF_8)
        val detail = try {
            JSONObject(text).optString("detail")
        } catch (e: Exception) {
            ""
        }
        return when {
            detail.isNotEmpty() -> detail
            response.status == 401 -> "The server didn't accept this phone"
            else -> "Server answered HTTP ${response.status}"
        }
    }

    companion object {
        private const val PAIRING_ID = "new"
        private const val CONNECT_TIMEOUT = 15_000

        fun sha256Hex(data: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

        /** "192.168.1.20:8000" -> "http://192.168.1.20:8000", "example.com" -> "https://example.com". */
        fun normalizeUrl(input: String): String {
            var url = input.trim().trimEnd('/')
            if (!url.startsWith("http://") && !url.startsWith("https://")) {
                val host = url.substringBefore(':').substringBefore('/')
                val local = host == "localhost" || host.matches(Regex("""\d{1,3}(\.\d{1,3}){3}""")) || host.endsWith(".local")
                url = (if (local) "http://" else "https://") + url
            }
            val parsed = URL(url)
            if (parsed.host.isNullOrEmpty()) throw ApiException("That server address doesn't look right")
            return url
        }
    }
}
