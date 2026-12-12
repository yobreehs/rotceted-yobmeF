// Crash capture and reporting.

package by.sheerboy.femboydetector.util

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.util.Log
import androidx.compose.ui.graphics.Color
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class CrashHandler(private val context: Context, private val default: Thread.UncaughtExceptionHandler?) :
    Thread.UncaughtExceptionHandler {

    companion object {
        private var lastTrace: String? = null

        fun getLastTrace(): String? = lastTrace
    }

    override fun uncaughtException(thread: Thread, throwable: Throwable) {
        val timestamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())

        val trace = buildString {
            appendLine("=== CRASH REPORT ===")
            appendLine("Time: $timestamp")
            appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL}")
            appendLine("Android: ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
            @Suppress("DEPRECATION")
            appendLine("Thread: ${thread.name} (id=${thread.id})")
            appendLine("")
            appendLine("${throwable::class.qualifiedName}: ${throwable.message}")
            appendLine("")
            throwable.stackTrace.forEach { appendLine("    at $it") }
            var cause = throwable.cause
            var depth = 0
            while (cause != null && depth < 10) {
                appendLine("")
                appendLine("Caused by: ${cause::class.qualifiedName}: ${cause.message}")
                cause.stackTrace.forEach { appendLine("    at $it") }
                cause = cause.cause
                depth++
            }
            appendLine("")
            appendLine("=== END ===")
        }

        lastTrace = trace

        Log.e("DetectorCrash", trace)

        try {
            val dir = File(context.cacheDir, "crashes")
            dir.mkdirs()
            File(dir, "crash_${System.currentTimeMillis()}.txt").writeText(trace)
        } catch (_: Exception) {}

        try {
            context.getSharedPreferences("crash_reports", Context.MODE_PRIVATE)
                .edit()
                .putString("last_crash", trace)
                .putLong("last_crash_time", System.currentTimeMillis())
                .apply()
        } catch (_: Exception) {}

        try {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("crash", trace))
        } catch (_: Exception) {}

        default?.uncaughtException(thread, throwable)
    }
}

fun Color.coerceIn(low: Color, high: Color): Color {
    return this
}
