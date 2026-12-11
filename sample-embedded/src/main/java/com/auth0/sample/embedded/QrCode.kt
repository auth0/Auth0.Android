package com.auth0.sample.embedded

import android.graphics.Bitmap
import android.graphics.Color
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.WriterException
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private const val QR_SIZE_PX = 512
private val QR_DISPLAY_SIZE = 224.dp
private val QR_CORNER_RADIUS = 12.dp
private val QR_PADDING = 12.dp

/**
 * Draws [content] as a QR code centered in the available width, on a white rounded backing so it scans in dark
 * theme too. The content may hold a secret: it is only rendered on screen and is never logged or stored.
 *
 * The QR code is encoded off the main thread; its space stays empty until it is ready, and stays empty when
 * [content] is empty or can't be encoded.
 */
@Composable
internal fun QrCode(content: String, contentDescription: String, modifier: Modifier = Modifier) {
    val bitmap by produceState<ImageBitmap?>(initialValue = null, content) {
        value = withContext(Dispatchers.Default) { encodeQr(content) }
    }
    Box(modifier = modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        Box(modifier = Modifier.size(QR_DISPLAY_SIZE)) {
            bitmap?.let {
                Image(
                    bitmap = it,
                    contentDescription = contentDescription,
                    modifier = Modifier
                        .size(QR_DISPLAY_SIZE)
                        .clip(RoundedCornerShape(QR_CORNER_RADIUS))
                        .background(androidx.compose.ui.graphics.Color.White)
                        .padding(QR_PADDING),
                )
            }
        }
    }
}

/** Encodes [content] as a QR code bitmap, or returns `null` when it is empty or too long for a QR code. */
private fun encodeQr(content: String): ImageBitmap? {
    if (content.isEmpty()) return null
    val hints = mapOf(
        EncodeHintType.CHARACTER_SET to "UTF-8",
        EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
        EncodeHintType.MARGIN to 1,
    )
    val matrix = try {
        QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, QR_SIZE_PX, QR_SIZE_PX, hints)
    } catch (e: WriterException) {
        return null
    }
    val pixels = IntArray(matrix.width * matrix.height)
    for (y in 0 until matrix.height) {
        for (x in 0 until matrix.width) {
            pixels[y * matrix.width + x] = if (matrix[x, y]) Color.BLACK else Color.WHITE
        }
    }
    val bitmap = Bitmap.createBitmap(pixels, matrix.width, matrix.height, Bitmap.Config.ARGB_8888)
    return bitmap.asImageBitmap()
}
