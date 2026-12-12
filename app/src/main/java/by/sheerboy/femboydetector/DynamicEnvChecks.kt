// GPU emulation and user-profile checks.

package by.sheerboy.femboydetector

import android.content.Context
import android.opengl.EGL14
import android.opengl.EGLConfig
import android.opengl.GLES20
import android.os.Build
import android.os.UserHandle
import android.os.UserManager
import by.sheerboy.femboydetector.model.CheckResult

object DynamicEnvChecks {

    fun checkGpuEmulator(context: Context): CheckResult {
        val id = "gpu_emulator"
        val renderer = queryGlesRenderer()
        if (renderer.isNullOrBlank()) {
            return CheckResult(id, "PASS", "GL renderer unavailable — skipped")
        }
        val soft = listOf("llvmpipe", "swiftshader", "softpipe", "virgl", "android emulator opengl", "chromium")
        val hit = soft.firstOrNull { renderer.lowercase().contains(it) }
        return if (hit != null) {
            CheckResult(id, "WARN", "Software GPU renderer: $renderer", listOf(renderer))
        } else {
            CheckResult(id, "PASS", "GL renderer: $renderer")
        }
    }

    private fun queryGlesRenderer(): String? {
        return try {
            val display = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY)
            if (display == EGL14.EGL_NO_DISPLAY) return null
            val ver = IntArray(2)
            if (!EGL14.eglInitialize(display, ver, 0, ver, 1)) return null
            try {
                val attrs = intArrayOf(
                    EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
                    EGL14.EGL_NONE
                )
                val cfg = arrayOfNulls<EGLConfig>(1)
                val n = IntArray(1)
                if (!EGL14.eglChooseConfig(display, attrs, 0, cfg, 0, 1, n, 0) || n[0] < 1) return null
                val ctxAttr = intArrayOf(EGL14.EGL_CONTEXT_CLIENT_VERSION, 2, EGL14.EGL_NONE)
                val ctx = EGL14.eglCreateContext(display, cfg[0], EGL14.EGL_NO_CONTEXT, ctxAttr, 0)
                    ?: return null
                val surfAttrs = intArrayOf(EGL14.EGL_WIDTH, 1, EGL14.EGL_HEIGHT, 1, EGL14.EGL_NONE)
                val surf = EGL14.eglCreatePbufferSurface(display, cfg[0], surfAttrs, 0) ?: return null
                if (!EGL14.eglMakeCurrent(display, surf, surf, ctx)) return null
                val s = GLES20.glGetString(GLES20.GL_RENDERER)
                EGL14.eglMakeCurrent(display, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT)
                EGL14.eglDestroySurface(display, surf)
                EGL14.eglDestroyContext(display, ctx)
                s
            } finally {
                EGL14.eglTerminate(display)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private val USER_HANDLE_RE = Regex("""UserHandle\{(-?\d+)\}""")

    private fun userIdOf(h: UserHandle): Int? =
        USER_HANDLE_RE.find(h.toString())?.groupValues?.get(1)?.toIntOrNull()

    fun checkWorkProfile(context: Context): CheckResult {
        val id = "work_profile"
        return try {
            val um = context.getSystemService(Context.USER_SERVICE) as? UserManager
                ?: return CheckResult(id, "SKIP", "No UserManager")
            val profiles = try { um.userProfiles } catch (_: Throwable) { emptyList() }
            val extras = profiles.filter { userIdOf(it) != 0 }
            val extraIds = extras.mapNotNull { userIdOf(it) }.sorted()

            val isSamsung = Build.MANUFACTURER.equals("samsung", ignoreCase = true) ||
                Build.BRAND.equals("samsung", ignoreCase = true) ||
                DetectorEngine.getProp("ro.config.knox").isNotEmpty()
            val hasSecureFolder = listOf(
                "com.samsung.knox.securefolder",
                "com.samsung.android.knox.containercore",
                "com.samsung.android.knox.containeragent"
            ).any { pkg -> runCatching { context.packageManager.getPackageInfo(pkg, 0) }.isSuccess }
            val isKnoxWhitelisted: (Int) -> Boolean = { uid ->
                (isSamsung || hasSecureFolder) && (uid in 95..99 || uid in 150..199)
            }
            val knoxIds = extraIds.filter(isKnoxWhitelisted)
            val suspiciousExtras = extras.filter { h ->
                val uid = userIdOf(h)
                uid == null || !isKnoxWhitelisted(uid)
            }

            when {
                extras.isEmpty() -> CheckResult(id, "PASS", "Single profile, no separate container")
                suspiciousExtras.isEmpty() ->
                    CheckResult(
                        id, "PASS",
                        "Samsung Knox Secure Folder / Dual Messenger whitelisted (users: ${knoxIds.joinToString(" ")})"
                    )
                else -> CheckResult(
                    id, "WARN",
                    "Separate profile/container present: profiles=${suspiciousExtras.joinToString(",") { it.toString() }}",
                    suspiciousExtras.map { it.toString() }
                )
            }
        } catch (e: Exception) {
            CheckResult(id, "WARN", e.message ?: "work profile check error")
        }
    }
}
