// Legacy SharedPreferences settings.

package by.sheerboy.femboydetector.util

import android.content.Context
import android.content.SharedPreferences
import by.sheerboy.femboydetector.model.AppTheme

class SettingsManager(context: Context) {
    private val prefs: SharedPreferences = context.getSharedPreferences("detector_settings", Context.MODE_PRIVATE)

    var ruLang: Boolean
        get() = prefs.getBoolean("ru_lang", false)
        set(value) = prefs.edit().putBoolean("ru_lang", value).apply()

    var currentTheme: AppTheme
        get() {
            val stored = prefs.getString("theme", AppTheme.SYSTEM.name) ?: AppTheme.SYSTEM.name
            return runCatching { AppTheme.valueOf(stored) }.getOrDefault(AppTheme.SYSTEM)
        }
        set(value) = prefs.edit().putString("theme", value.name).apply()

    var customRomDetection: Boolean
        get() = prefs.getBoolean("custom_rom", false)
        set(value) = prefs.edit().putBoolean("custom_rom", value).apply()

    var crlChecks: Boolean
        get() = prefs.getBoolean("crl_checks", false)
        set(value) = prefs.edit().putBoolean("crl_checks", value).apply()

    var ignoreWarn: Boolean
        get() = prefs.getBoolean("ignore_warn", false)
        set(value) = prefs.edit().putBoolean("ignore_warn", value).apply()

    var hidePassed: Boolean
        get() = prefs.getBoolean("hide_passed", false)
        set(value) = prefs.edit().putBoolean("hide_passed", value).apply()

    var useDynamicColor: Boolean
        get() = prefs.getBoolean("dynamic_color", false)
        set(value) = prefs.edit().putBoolean("dynamic_color", value).apply()

    var firstLaunch: Boolean
        get() = prefs.getBoolean("first_launch", true)
        set(value) = prefs.edit().putBoolean("first_launch", value).apply()

}
