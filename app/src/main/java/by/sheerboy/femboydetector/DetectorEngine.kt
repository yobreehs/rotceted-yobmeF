// JNI holder and native check runner.

package by.sheerboy.femboydetector

import android.util.Log
import by.sheerboy.femboydetector.model.CheckResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

object DetectorEngine {

    private const val TAG = "DetectorEngine"

    init {
        System.loadLibrary("femboy_root_detector")
    }

    @JvmStatic
    private external fun nativeRunAllChecks(): Array<CheckResult>

    @JvmStatic
    private external fun nativeRunSingleCheck(checkId: String): CheckResult

    @JvmStatic
    private external fun nativeGetProp(name: String): String

    @JvmStatic
    private external fun nativeUnameRelease(): String

    @JvmStatic
    private external fun nativeAliveUids(): IntArray

    @JvmStatic
    private external fun nativeVpnKernelIfaces(): String

    fun getProp(name: String): String = runCatching { nativeGetProp(name) }.getOrDefault("")

    fun kernelRelease(): String = runCatching { nativeUnameRelease() }.getOrDefault("")

    fun aliveUids(): IntArray = runCatching { nativeAliveUids() }.getOrElse { IntArray(0) }

    fun vpnKernelIfaces(): String =
        try { nativeVpnKernelIfaces() } catch (_: Throwable) { "!ERR" }

    suspend fun runAll(): List<CheckResult> = withContext(Dispatchers.IO) {
        try {
            val results = nativeRunAllChecks().toList()
            results.filter { it.id == "custom_rom" }.forEach {
                Log.d(TAG, "custom_rom (runAll): foundItems.size=${it.foundItems.size}")
            }
            results
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            Log.w(TAG, "native runAll failed", e)
            emptyList()
        }
    }

    suspend fun runSingle(id: String): CheckResult = withContext(Dispatchers.IO) {
        try {
            val result = nativeRunSingleCheck(id)
            if (id == "custom_rom") {
                Log.d(TAG, "custom_rom (runSingle): foundItems.size=${result.foundItems.size}")
            }
            result
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            CheckResult(id, "SKIP", e.message ?: "error")
        }
    }
}
