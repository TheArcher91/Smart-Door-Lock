package com.biswas.houndgate.data

import android.graphics.BitmapFactory
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import okhttp3.Call
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException

object MjpegStreamReader {

    suspend fun streamFrames(
        api: SmartLockApi,
        onCallCreated: (Call) -> Unit,
        onFrame: (ImageBitmap) -> Unit,
        onError: (String) -> Unit
    ) = withContext(Dispatchers.IO) {
        val call = api.newStreamCall()
        if (call == null) {
            onError("Not signed in")
            return@withContext
        }
        onCallCreated(call)

        try {
            call.execute().use { resp ->
                if (!resp.isSuccessful) {
                    val raw = resp.body?.string().orEmpty()
                    val msg = try {
                        JSONObject(raw).optString("error", "Stream rejected (${resp.code})")
                    } catch (_: Exception) {
                        "Stream rejected (${resp.code})"
                    }
                    onError(msg)
                    return@withContext
                }

                val body = resp.body ?: run {
                    onError("Empty video stream")
                    return@withContext
                }
                val input = BufferedInputStream(body.byteStream(), 32 * 1024)

                while (currentCoroutineContext().isActive && !call.isCanceled()) {
                    var contentLength = -1
                    var sawHeader = false

                    while (true) {
                        val line = readAsciiLine(input) ?: return@withContext
                        if (line.isEmpty()) {
                            if (sawHeader) break
                            continue
                        }
                        sawHeader = true
                        if (line.startsWith("Content-Length:", ignoreCase = true)) {
                            contentLength = line.substringAfter(":").trim().toIntOrNull() ?: -1
                        }
                    }

                    if (contentLength in 100..500_000) {
                        val jpeg = readExact(input, contentLength) ?: return@withContext
                        if (jpeg.size >= 4 &&
                            (jpeg[0].toInt() and 0xFF) == 0xFF &&
                            (jpeg[1].toInt() and 0xFF) == 0xD8
                        ) {
                            val bmp = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size)
                            if (bmp != null) {
                                onFrame(bmp.asImageBitmap())
                            }
                        }
                    }
                }
            }
        } catch (e: IOException) {
            if (!call.isCanceled() && currentCoroutineContext().isActive) {
                onError("Stream disconnected: ${e.message ?: "connection closed"}")
            }
        } catch (e: Exception) {
            if (!call.isCanceled() && currentCoroutineContext().isActive) {
                onError(e.message ?: "Stream error")
            }
        }
    }

    private fun readAsciiLine(input: BufferedInputStream): String? {
        val out = ByteArrayOutputStream(64)
        while (true) {
            val b = input.read()
            if (b == -1) return if (out.size() == 0) null else out.toString("ISO-8859-1")
            if (b == '\n'.code) break
            if (b != '\r'.code) out.write(b)
        }
        return out.toString("ISO-8859-1")
    }

    private fun readExact(input: BufferedInputStream, length: Int): ByteArray? {
        val buf = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val read = input.read(buf, offset, length - offset)
            if (read == -1) return null
            offset += read
        }
        return buf
    }
}
