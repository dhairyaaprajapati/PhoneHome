package io.github.dhairyaaprajapati.phonehome

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CameraMetadata
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.util.Log
import android.util.Size
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Takes one front-camera photo when someone fails the owner check (only if you switched it on).
 *
 * It only ever runs while PhoneHome's own check screen is on display. Android blocks background camera
 * use, and this project respects that rather than working around it. Android's green camera indicator
 * shows while it runs.
 */
object IntruderCamera {
    private const val TAG = "PhoneHome"
    private const val WARMUP_FRAMES = 4  // let auto-exposure settle before keeping a frame
    private const val TIMEOUT_MS = 5_000L

    @SuppressLint("MissingPermission")
    fun capture(context: Context, onResult: (ByteArray?) -> Unit) {
        val app = context.applicationContext
        if (app.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            onResult(null)
            return
        }
        val manager = app.getSystemService(CameraManager::class.java)
        if (manager == null) {
            onResult(null)
            return
        }
        val cameraId = try {
            manager.cameraIdList.firstOrNull {
                manager.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_FRONT
            }
        } catch (e: Exception) {
            null
        }
        if (cameraId == null) {
            onResult(null)
            return
        }
        val characteristics = manager.getCameraCharacteristics(cameraId)
        val sizes = characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)?.getOutputSizes(ImageFormat.JPEG)
        val size = sizes?.filter { it.width <= 1280 && it.height <= 1280 }?.maxByOrNull { it.width * it.height } ?: Size(640, 480)
        val orientation = characteristics.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 270

        val thread = HandlerThread("phonehome-camera").apply { start() }
        val handler = Handler(thread.looper)
        val reader = ImageReader.newInstance(size.width, size.height, ImageFormat.JPEG, 2)
        val done = AtomicBoolean(false)
        var camera: CameraDevice? = null
        var session: CameraCaptureSession? = null
        var frames = 0

        fun finish(bytes: ByteArray?) {
            if (!done.compareAndSet(false, true)) return
            try {
                session?.close()
            } catch (e: Exception) {
                Log.w(TAG, "Closing the camera session failed", e)
            }
            try {
                camera?.close()
            } catch (e: Exception) {
                Log.w(TAG, "Closing the camera failed", e)
            }
            reader.close()
            thread.quitSafely()
            onResult(bytes)
        }

        handler.postDelayed({ finish(null) }, TIMEOUT_MS)

        reader.setOnImageAvailableListener({ source ->
            val image = try {
                source.acquireNextImage()
            } catch (e: Exception) {
                null
            }
            if (image != null) {
                var bytes: ByteArray? = null
                try {
                    frames++
                    if (frames >= WARMUP_FRAMES) {
                        val buffer = image.planes[0].buffer
                        bytes = ByteArray(buffer.remaining()).also { buffer.get(it) }
                    }
                } finally {
                    image.close()
                }
                if (bytes != null) finish(bytes)
            }
        }, handler)

        try {
            manager.openCamera(cameraId, object : CameraDevice.StateCallback() {
                // createCaptureSession(List, ...) is deprecated, but its replacement needs Android 11 and we support 10.
                @Suppress("DEPRECATION")
                override fun onOpened(device: CameraDevice) {
                    camera = device
                    try {
                        device.createCaptureSession(listOf(reader.surface), object : CameraCaptureSession.StateCallback() {
                            override fun onConfigured(configured: CameraCaptureSession) {
                                session = configured
                                try {
                                    val request = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
                                    request.addTarget(reader.surface)
                                    request.set(CaptureRequest.CONTROL_MODE, CameraMetadata.CONTROL_MODE_AUTO)
                                    request.set(CaptureRequest.CONTROL_AE_MODE, CameraMetadata.CONTROL_AE_MODE_ON)
                                    request.set(CaptureRequest.JPEG_ORIENTATION, orientation)
                                    request.set(CaptureRequest.JPEG_QUALITY, 75.toByte())
                                    configured.setRepeatingRequest(request.build(), null, handler)
                                } catch (e: Exception) {
                                    Log.w(TAG, "Camera request failed", e)
                                    finish(null)
                                }
                            }

                            override fun onConfigureFailed(failed: CameraCaptureSession) {
                                finish(null)
                            }
                        }, handler)
                    } catch (e: Exception) {
                        Log.w(TAG, "Camera session failed", e)
                        finish(null)
                    }
                }

                override fun onDisconnected(device: CameraDevice) {
                    camera = device
                    finish(null)
                }

                override fun onError(device: CameraDevice, error: Int) {
                    camera = device
                    finish(null)
                }
            }, handler)
        } catch (e: Exception) {
            Log.w(TAG, "Couldn't open the front camera", e)
            finish(null)
        }
    }
}
