// DataStore settings repository.

package by.sheerboy.femboydetector

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

val Context.dataStore by preferencesDataStore(name = "settings_preferences")

class SettingsRepository(private val context: Context) {
    companion object {
        val CUSTOM_ROM_ENABLED = booleanPreferencesKey("custom_rom_enabled")
        val CRL_CHECKS_ENABLED = booleanPreferencesKey("crl_checks_enabled")
        val IGNORE_WARN_ENABLED = booleanPreferencesKey("ignore_warn_enabled")
        val DYNAMIC_COLOR_INSTEAD_OF_GREEN = booleanPreferencesKey("dynamic_color_instead_of_green")
    }

    val dynamicColorInsteadOfGreen: Flow<Boolean> = context.dataStore.data.map { preferences ->
        preferences[DYNAMIC_COLOR_INSTEAD_OF_GREEN] ?: false
    }

    suspend fun setDynamicColorInsteadOfGreen(enabled: Boolean) {
        context.dataStore.edit { preferences ->
            preferences[DYNAMIC_COLOR_INSTEAD_OF_GREEN] = enabled
        }
    }

    val customRomEnabled: Flow<Boolean> = context.dataStore.data.map { preferences ->
        preferences[CUSTOM_ROM_ENABLED] ?: false
    }

    suspend fun setCustomRomEnabled(enabled: Boolean) {
        context.dataStore.edit { preferences ->
            preferences[CUSTOM_ROM_ENABLED] = enabled
        }
    }

    val crlChecksEnabled: Flow<Boolean> = context.dataStore.data.map { preferences ->
        preferences[CRL_CHECKS_ENABLED] ?: false
    }

    suspend fun setCrlChecksEnabled(enabled: Boolean) {
        context.dataStore.edit { preferences ->
            preferences[CRL_CHECKS_ENABLED] = enabled
        }
    }

    val ignoreWarnEnabled: Flow<Boolean> = context.dataStore.data.map { preferences ->
        preferences[IGNORE_WARN_ENABLED] ?: false
    }

    suspend fun setIgnoreWarnEnabled(enabled: Boolean) {
        context.dataStore.edit { preferences ->
            preferences[IGNORE_WARN_ENABLED] = enabled
        }
    }
}
