package ve.soberania.escudo.security

import com.google.zxing.BinaryBitmap
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer

object QrFrameDecoder {

    private val reader = MultiFormatReader()

    fun decodeLuminance(
        data: ByteArray,
        width: Int,
        height: Int,
        rowStride: Int = width
    ): String? {
        if (width <= 0 || height <= 0) return null
        val packed = if (rowStride == width && data.size >= width * height) {
            data
        } else {
            if (rowStride < width || data.size < rowStride * (height - 1) + width) return null
            ByteArray(width * height).also { out ->
                for (row in 0 until height) {
                    System.arraycopy(data, row * rowStride, out, row * width, width)
                }
            }
        }
        val source = PlanarYUVLuminanceSource(packed, width, height, 0, 0, width, height, false)
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        return runCatching { reader.decodeWithState(bitmap).text }.getOrNull().also {
            reader.reset()
        }
    }
}
