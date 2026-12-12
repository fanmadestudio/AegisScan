package com.security.aegisscan.data.local

import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.settingsStore by preferencesDataStore(name = "aegisscan_settings")

/**
 * Penyimpanan lokal pengaturan (API Key VirusTotal & daftar Whitelist aplikasi terpercaya).
 * Data tidak pernah keluar dari perangkat.
 */
class SettingsDataStore(context: Context) {

    private val dataStore = context.applicationContext.settingsStore

    val apiKey: Flow<String> = dataStore.data.map { it[KEY_API] ?: "" }

    val whitelistedPackages: Flow<Set<String>> = dataStore.data.map { it[KEY_WHITELIST] ?: emptySet() }

    suspend fun saveApiKey(apiKey: String) {
        dataStore.edit { it[KEY_API] = apiKey.trim() }
    }

    suspend fun setWhitelisted(packageName: String, whitelisted: Boolean) {
        dataStore.edit { prefs ->
            val current = prefs[KEY_WHITELIST] ?: emptySet()
            prefs[KEY_WHITELIST] = if (whitelisted) current + packageName else current - packageName
        }
    }

    suspend fun clearWhitelist() {
        dataStore.edit { prefs -> prefs[KEY_WHITELIST] = emptySet() }
    }

    private companion object {
        val KEY_API = stringPreferencesKey("virustotal_api_key")
        val KEY_WHITELIST = stringSetPreferencesKey("whitelisted_packages")
    }
}
