package com.amurcanov.tgwsproxy

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.distinctUntilChanged

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "proxy_settings")

class SettingsStore(private val context: Context) {

    companion object {
        const val DEFAULT_DIRECT_DC2_IP = "149.154.167.220"
        const val DEFAULT_DIRECT_DC4_IP = "149.154.167.220"
        private const val LEGACY_DIRECT_DC_IP = "149.154.167.220"
        const val DEFAULT_LOG_SHOW_INFO = true
        const val DEFAULT_LOG_SHOW_ERROR = false
    }

    private object Keys {
        val THEME_MODE = stringPreferencesKey("theme_mode")
        val IS_DYNAMIC_COLOR = booleanPreferencesKey("is_dynamic_color")
        val THEME_PALETTE = stringPreferencesKey("theme_palette")
        val IS_DC_AUTO = booleanPreferencesKey("is_dc_auto")
        val DC1 = stringPreferencesKey("dc1")
        val DC2 = stringPreferencesKey("dc2")
        val DC3 = stringPreferencesKey("dc3")
        val DC4 = stringPreferencesKey("dc4")
        val PORT = stringPreferencesKey("port")
        val BIND_IP = stringPreferencesKey("bind_ip")
        val DIRECT_MEDIA = booleanPreferencesKey("telegram_media_trial")
        val MEDIA_LIMIT = intPreferencesKey("mobile_media_sessions")
        val POOL_SIZE = intPreferencesKey("pool_size")
        val CFPROXY_ENABLED = booleanPreferencesKey("cfproxy_enabled")
        val CF_MEDIA_EXPERIMENTAL = booleanPreferencesKey("cf_media_experimental")
        val CUSTOM_CF_DOMAIN_ENABLED = booleanPreferencesKey("custom_cf_domain_enabled")
        val CUSTOM_CF_DOMAIN = stringPreferencesKey("custom_cf_domain")
        val PERSONAL_CF_WORKER = stringPreferencesKey("personal_cf_worker")
        val UPSTREAM_MODE = intPreferencesKey("upstream_socks5_mode")
        val BUILTIN_DPI_MODE = intPreferencesKey("builtin_dpi_mode")
        val UPSTREAM_ENDPOINT = stringPreferencesKey("upstream_socks5_endpoint")
        val UPSTREAM_USER = stringPreferencesKey("upstream_socks5_user")
        val UPSTREAM_PASSWORD = stringPreferencesKey("upstream_socks5_password")
        val AUTO_START_ON_BOOT = booleanPreferencesKey("auto_start_on_boot")
        val SECRET_KEY = stringPreferencesKey("secret_key")
        val LOG_SHOW_DEBUG = booleanPreferencesKey("log_show_debug")
        val LOG_SHOW_INFO = booleanPreferencesKey("log_show_info")
        val LOG_SHOW_ERROR = booleanPreferencesKey("log_show_error")
        val LOG_SHOW_NULL = booleanPreferencesKey("log_show_null")
        val IS_EXPERIMENTAL_MODE = booleanPreferencesKey("is_experimental_mode")
        val UPDATE_LAST_CHECK_AT = longPreferencesKey("fork_update_last_check_at")
        val UPDATE_LATEST_VERSION = stringPreferencesKey("fork_update_latest_version")
        val UPDATE_LAST_ERROR = stringPreferencesKey("fork_update_last_error")
        val UPDATE_CHECK_INTERVAL_HOURS = intPreferencesKey("update_check_interval_hours")
        val UPDATE_POSTPONE_UNTIL = longPreferencesKey("fork_update_postpone_until")
        val UPDATE_POSTPONE_VERSION = stringPreferencesKey("fork_update_postpone_version")
        val UPDATE_DIALOG_LAST_SHOWN_VERSION = stringPreferencesKey("fork_update_dialog_last_shown_version")
        val UPDATE_DIALOG_LAST_SHOWN_AT = longPreferencesKey("fork_update_dialog_last_shown_at")
        val UPDATE_DIALOG_LAST_ACTION_VERSION = stringPreferencesKey("fork_update_dialog_last_action_version")
        val UPDATE_DIALOG_LAST_ACTION = stringPreferencesKey("fork_update_dialog_last_action")
        val UPDATE_DIALOG_LAST_ACTION_AT = longPreferencesKey("fork_update_dialog_last_action_at")
        val DIRECT_DC_DEFAULTS_MIGRATED = booleanPreferencesKey("direct_dc_defaults_migrated")
        val DIRECT_DC_DEFAULTS_V2_MIGRATED = booleanPreferencesKey("direct_dc_defaults_v2_migrated")
        val SIMPLE_TRANSPORT_MIGRATED = booleanPreferencesKey("simple_transport_v1280_migrated")
    }

    val isReady: Flow<Boolean> = context.dataStore.data.map { true }
    val isExperimentalMode: Flow<Boolean> = context.dataStore.data.map { it[Keys.IS_EXPERIMENTAL_MODE] ?: false }
    val themeMode: Flow<String> = context.dataStore.data.map { it[Keys.THEME_MODE] ?: "system" }
    val isDynamicColor: Flow<Boolean> = context.dataStore.data.map { it[Keys.IS_DYNAMIC_COLOR] ?: true }
    val themePalette: Flow<String> = context.dataStore.data.map { it[Keys.THEME_PALETTE] ?: "indigo" }
    val isDcAuto: Flow<Boolean> = context.dataStore.data.map { it[Keys.IS_DC_AUTO] ?: true }
    val dc1: Flow<String> = context.dataStore.data.map { it[Keys.DC1] ?: "" }
    val dc2: Flow<String> = context.dataStore.data.map { it[Keys.DC2] ?: DEFAULT_DIRECT_DC2_IP }
    val dc3: Flow<String> = context.dataStore.data.map { it[Keys.DC3] ?: "" }
    val dc4: Flow<String> = context.dataStore.data.map { it[Keys.DC4] ?: DEFAULT_DIRECT_DC4_IP }
    val dc5: Flow<String> = context.dataStore.data.map { it[stringPreferencesKey("dc5")] ?: "" }
    val dc203: Flow<String> = context.dataStore.data.map { it[stringPreferencesKey("dc203")] ?: "" }
    val dc1m: Flow<String> = context.dataStore.data.map { it[stringPreferencesKey("dc1m")] ?: "" }
    val dc2m: Flow<String> = context.dataStore.data.map { it[stringPreferencesKey("dc2m")] ?: "" }
    val dc3m: Flow<String> = context.dataStore.data.map { it[stringPreferencesKey("dc3m")] ?: "" }
    val dc4m: Flow<String> = context.dataStore.data.map { it[stringPreferencesKey("dc4m")] ?: "" }
    val dc5m: Flow<String> = context.dataStore.data.map { it[stringPreferencesKey("dc5m")] ?: "" }
    val dc203m: Flow<String> = context.dataStore.data.map { it[stringPreferencesKey("dc203m")] ?: "" }
    val port: Flow<String> = context.dataStore.data.map { it[Keys.PORT] ?: "1443" }
    val bindIp: Flow<String> = context.dataStore.data.map { it[Keys.BIND_IP] ?: "127.0.0.1" }
    val directMedia: Flow<Boolean> = context.dataStore.data.map { it[Keys.DIRECT_MEDIA] ?: false }
    suspend fun saveDirectMedia(value: Boolean) {
        context.dataStore.edit { it[Keys.DIRECT_MEDIA] = value }
    }

    val mobileMediaLimit: Flow<Int> = context.dataStore.data.map { it[Keys.MEDIA_LIMIT] ?: 1 }
    suspend fun saveMobileMediaLimit(limit: Int) {
        require(limit in listOf(0, 1, 2, 4))
        context.dataStore.edit { it[Keys.MEDIA_LIMIT] = limit }
    }

    val poolSize: Flow<Int> = context.dataStore.data.map { it[Keys.POOL_SIZE] ?: 4 }
    val cfproxyEnabled: Flow<Boolean> = context.dataStore.data.map { it[Keys.CFPROXY_ENABLED] ?: true }
    val cfMediaExperimental: Flow<Boolean> = context.dataStore.data.map { it[Keys.CF_MEDIA_EXPERIMENTAL] ?: true }
    val customCfDomainEnabled: Flow<Boolean> = context.dataStore.data.map { it[Keys.CUSTOM_CF_DOMAIN_ENABLED] ?: false }
    val customCfDomain: Flow<String> = context.dataStore.data.map { it[Keys.CUSTOM_CF_DOMAIN] ?: "" }
    val builtinDpiMode: Flow<Int> = context.dataStore.data.map { (it[Keys.BUILTIN_DPI_MODE] ?: 0).coerceIn(0, 3) }

    suspend fun saveBuiltinDpiMode(mode: Int) {
        require(mode in 0..3)
        context.dataStore.edit {
            it[Keys.BUILTIN_DPI_MODE] = mode
            if (mode == 3) {
                it[Keys.CFPROXY_ENABLED] = true
                it[Keys.CF_MEDIA_EXPERIMENTAL] = true
            }
        }
    }

    class UpstreamConfiguration(
        val mode: Int, val endpoint: String, val username: String, val password: String
    ) {
        fun nativeAddress(): String = when {
            mode == 0 -> ""
            username.isBlank() -> endpoint
            else -> "$username:$password@$endpoint"
        }

        fun isValid(): Boolean {
            if (mode == 0) return true
            if (mode !in 1..2) return false
            val split = endpoint.lastIndexOf(':')
            if (split <= 0 || endpoint.substring(split + 1).toIntOrNull() !in 1..65535) return false
            val host = endpoint.substring(0, split)
            val bareHost = host.removePrefix("[").removeSuffix("]")
            if (host.length > 255 || bareHost.isBlank() || bareHost.any {
                    !(it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '.' || it == '-' || it == ':')
                }) return false
            return if (username.isEmpty()) password.isEmpty()
                else password.isNotEmpty() && !username.contains(':') && !username.contains('@')
                    && username.toByteArray().size <= 255 && password.toByteArray().size <= 255
                    && username.none { it.isISOControl() } && password.none { it.isISOControl() }
        }
    }

    val upstreamConfiguration: Flow<UpstreamConfiguration> = context.dataStore.data.map {
        UpstreamConfiguration(
            it[Keys.UPSTREAM_MODE] ?: 0,
            it[Keys.UPSTREAM_ENDPOINT].orEmpty(),
            it[Keys.UPSTREAM_USER].orEmpty(),
            it[Keys.UPSTREAM_PASSWORD].orEmpty()
        )
    }

    suspend fun saveUpstreamConfiguration(config: UpstreamConfiguration) {
        require(config.isValid())
        context.dataStore.edit {
            it[Keys.UPSTREAM_MODE] = config.mode
            it[Keys.UPSTREAM_ENDPOINT] = config.endpoint
            it[Keys.UPSTREAM_USER] = config.username
            it[Keys.UPSTREAM_PASSWORD] = config.password
        }
    }

    data class WorkerConfiguration(
        val domain: String, val cfEnabled: Boolean, val mediaEnabled: Boolean, val domains: String
    )

    val personalCfWorker: Flow<String> = context.dataStore.data.map { it[Keys.PERSONAL_CF_WORKER] ?: "" }

    val workerConfiguration: Flow<WorkerConfiguration> = context.dataStore.data.map { prefs ->
        val worker = prefs[Keys.PERSONAL_CF_WORKER].orEmpty()
        val enabled = prefs[Keys.CFPROXY_ENABLED] ?: true
        val custom = if (prefs[Keys.CUSTOM_CF_DOMAIN_ENABLED] == true)
            prefs[Keys.CUSTOM_CF_DOMAIN].orEmpty() else ""
        val legacyDomains = if (enabled) listOf(custom, worker).filter { it.isNotBlank() }.joinToString(",") else ""
        // Match the native parser for legacy custom-domain lists and wizard
        // domains. A Worker is opt-in even if the public media flag is off.
        val configuredWorker = legacyDomains.split(Regex("[,;\\s]+")).firstOrNull { item ->
            val lower = item.trim().lowercase(java.util.Locale.ROOT)
            val host = lower.removePrefix("worker:").removePrefix("https://")
                .removePrefix("http://").removePrefix("wss://").removePrefix("ws://")
                .substringBefore('/').substringBefore('?').substringBefore('#')
                .substringBefore(':').trimEnd('.')
            lower.startsWith("worker:") || host.endsWith(".workers.dev")
        }.orEmpty()
        val effectiveWorker = if (enabled) worker.ifBlank { configuredWorker } else ""
        WorkerConfiguration(effectiveWorker, enabled,
            enabled && ((prefs[Keys.CF_MEDIA_EXPERIMENTAL] ?: true) || effectiveWorker.isNotBlank()), effectiveWorker)
    }.distinctUntilChanged()

    suspend fun savePersonalCfWorker(domain: String) {
        context.dataStore.edit {
            it[Keys.PERSONAL_CF_WORKER] = domain
            it[Keys.CFPROXY_ENABLED] = true
            it[Keys.CF_MEDIA_EXPERIMENTAL] = true
        }
    }

    suspend fun removePersonalCfWorker() {
        context.dataStore.edit { it.remove(Keys.PERSONAL_CF_WORKER) }
    }

    val autoStartOnBoot: Flow<Boolean> = context.dataStore.data.map { it[Keys.AUTO_START_ON_BOOT] ?: false }
    val secretKey: Flow<String> = context.dataStore.data.map { it[Keys.SECRET_KEY] ?: "" }

    val logShowDebug: Flow<Boolean> = context.dataStore.data.map { it[Keys.LOG_SHOW_DEBUG] ?: false }
    val logShowInfo: Flow<Boolean> = context.dataStore.data.map { it[Keys.LOG_SHOW_INFO] ?: DEFAULT_LOG_SHOW_INFO }
    val logShowError: Flow<Boolean> = context.dataStore.data.map { it[Keys.LOG_SHOW_ERROR] ?: DEFAULT_LOG_SHOW_ERROR }
    val logShowNull: Flow<Boolean> = context.dataStore.data.map { it[Keys.LOG_SHOW_NULL] ?: false }
    val updateLastCheckAt: Flow<Long> = context.dataStore.data.map { it[Keys.UPDATE_LAST_CHECK_AT] ?: 0L }
    val updateLatestVersion: Flow<String> = context.dataStore.data.map { it[Keys.UPDATE_LATEST_VERSION] ?: "" }
    val updateLastError: Flow<String> = context.dataStore.data.map { it[Keys.UPDATE_LAST_ERROR] ?: "" }
    val updateCheckIntervalHours: Flow<Int> = context.dataStore.data.map {
        it[Keys.UPDATE_CHECK_INTERVAL_HOURS] ?: DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
    }
    val updatePostponeUntil: Flow<Long> = context.dataStore.data.map { it[Keys.UPDATE_POSTPONE_UNTIL] ?: 0L }
    val updatePostponeVersion: Flow<String> = context.dataStore.data.map { it[Keys.UPDATE_POSTPONE_VERSION] ?: "" }
    val updateDialogLastShownVersion: Flow<String> = context.dataStore.data.map { it[Keys.UPDATE_DIALOG_LAST_SHOWN_VERSION] ?: "" }
    val updateDialogLastShownAt: Flow<Long> = context.dataStore.data.map { it[Keys.UPDATE_DIALOG_LAST_SHOWN_AT] ?: 0L }
    val updateDialogLastActionVersion: Flow<String> = context.dataStore.data.map { it[Keys.UPDATE_DIALOG_LAST_ACTION_VERSION] ?: "" }
    val updateDialogLastAction: Flow<String> = context.dataStore.data.map { it[Keys.UPDATE_DIALOG_LAST_ACTION] ?: "" }
    val updateDialogLastActionAt: Flow<Long> = context.dataStore.data.map { it[Keys.UPDATE_DIALOG_LAST_ACTION_AT] ?: 0L }

    suspend fun saveProxyPort(port: String) {
        require((port.toIntOrNull() ?: 0) in 1..65535)
        context.dataStore.edit { it[Keys.PORT] = port }
    }

    suspend fun saveCfEnabled(enabled: Boolean) {
        context.dataStore.edit {
            it[Keys.CFPROXY_ENABLED] = enabled
            it[Keys.IS_DC_AUTO] = true
        }
    }

    suspend fun saveCfMediaEnabled(enabled: Boolean) {
        context.dataStore.edit { it[Keys.CF_MEDIA_EXPERIMENTAL] = enabled }
    }

    suspend fun saveSecretKey(key: String) {
        context.dataStore.edit { it[Keys.SECRET_KEY] = key }
    }

    suspend fun saveThemeMode(mode: String) {
        context.dataStore.edit { it[Keys.THEME_MODE] = mode }
    }

    suspend fun saveDynamicColor(enabled: Boolean) {
        context.dataStore.edit { it[Keys.IS_DYNAMIC_COLOR] = enabled }
    }

    suspend fun saveThemePalette(palette: String) {
        context.dataStore.edit { it[Keys.THEME_PALETTE] = palette }
    }

    suspend fun saveLogFilters(debug: Boolean, info: Boolean, error: Boolean, isNull: Boolean) {
        context.dataStore.edit {
            it[Keys.LOG_SHOW_DEBUG] = debug
            it[Keys.LOG_SHOW_INFO] = info
            it[Keys.LOG_SHOW_ERROR] = error
            it[Keys.LOG_SHOW_NULL] = isNull
        }
    }

    suspend fun saveUpdateState(lastCheckAt: Long, latestVersion: String, error: String) {
        context.dataStore.edit {
            it[Keys.UPDATE_LAST_CHECK_AT] = lastCheckAt
            it[Keys.UPDATE_LATEST_VERSION] = latestVersion
            it[Keys.UPDATE_LAST_ERROR] = error
        }
    }

    suspend fun saveUpdateCheckIntervalHours(hours: Int) {
        context.dataStore.edit { it[Keys.UPDATE_CHECK_INTERVAL_HOURS] = hours }
    }

    suspend fun saveAutoStartOnBoot(enabled: Boolean) {
        context.dataStore.edit { it[Keys.AUTO_START_ON_BOOT] = enabled }
    }

    suspend fun saveUpdatePostpone(version: String, until: Long) {
        context.dataStore.edit {
            it[Keys.UPDATE_POSTPONE_VERSION] = version
            it[Keys.UPDATE_POSTPONE_UNTIL] = until
        }
    }

    suspend fun saveUpdateDialogShown(version: String, shownAt: Long) {
        context.dataStore.edit {
            it[Keys.UPDATE_DIALOG_LAST_SHOWN_VERSION] = version
            it[Keys.UPDATE_DIALOG_LAST_SHOWN_AT] = shownAt
        }
    }

    suspend fun saveUpdateDialogAction(version: String, action: String, actedAt: Long) {
        context.dataStore.edit {
            it[Keys.UPDATE_DIALOG_LAST_ACTION_VERSION] = version
            it[Keys.UPDATE_DIALOG_LAST_ACTION] = action
            it[Keys.UPDATE_DIALOG_LAST_ACTION_AT] = actedAt
        }
    }

    suspend fun migrateLegacyDefaults() {
        context.dataStore.edit {
            if (it[Keys.SIMPLE_TRANSPORT_MIGRATED] != true) {
                it[Keys.IS_DC_AUTO] = true
                it[Keys.IS_EXPERIMENTAL_MODE] = false
                it[Keys.BIND_IP] = "127.0.0.1"
                it[Keys.POOL_SIZE] = 4
                // Preserve an explicitly configured legacy Worker, but stop
                // carrying hidden public-domain overrides into the new UI.
                if (it[Keys.PERSONAL_CF_WORKER].isNullOrBlank() && it[Keys.CUSTOM_CF_DOMAIN_ENABLED] == true) {
                    val legacy = it[Keys.CUSTOM_CF_DOMAIN].orEmpty().split(Regex("[,;\\s]+")).firstOrNull { item ->
                        val lower = item.trim().lowercase(java.util.Locale.ROOT)
                        val host = lower.removePrefix("worker:").removePrefix("https://")
                            .removePrefix("http://").removePrefix("wss://").removePrefix("ws://")
                            .substringBefore('/').substringBefore('?').substringBefore('#')
                            .substringBefore(':').trimEnd('.')
                        lower.startsWith("worker:") || host.endsWith(".workers.dev")
                    }
                    if (!legacy.isNullOrBlank()) it[Keys.PERSONAL_CF_WORKER] = legacy
                }
                it.remove(Keys.CUSTOM_CF_DOMAIN_ENABLED)
                it.remove(Keys.CUSTOM_CF_DOMAIN)
                it.remove(Keys.BUILTIN_DPI_MODE)
                it.remove(Keys.UPSTREAM_MODE)
                it.remove(Keys.UPSTREAM_ENDPOINT)
                it.remove(Keys.UPSTREAM_USER)
                it.remove(Keys.UPSTREAM_PASSWORD)
                it[Keys.SIMPLE_TRANSPORT_MIGRATED] = true
            }
            if (it[Keys.DIRECT_DC_DEFAULTS_V2_MIGRATED] == true) return@edit

            val dc2 = it[Keys.DC2].orEmpty().trim()
            if (dc2.isBlank() || dc2 == LEGACY_DIRECT_DC_IP) {
                it[Keys.DC2] = DEFAULT_DIRECT_DC2_IP
            }

            val dc4 = it[Keys.DC4].orEmpty().trim()
            if (dc4.isBlank() || dc4 == LEGACY_DIRECT_DC_IP) {
                it[Keys.DC4] = DEFAULT_DIRECT_DC4_IP
            }

            it[Keys.DIRECT_DC_DEFAULTS_MIGRATED] = true
            it[Keys.DIRECT_DC_DEFAULTS_V2_MIGRATED] = true
        }
    }

    suspend fun saveAll(isDcAuto: Boolean, dc1: String, dc2: String, dc3: String, dc4: String, dc5: String, dc203: String,
                        dc1m: String, dc2m: String, dc3m: String, dc4m: String, dc5m: String, dc203m: String,
                        isExperimental: Boolean, bindIp: String, port: String, poolSize: Int,
                        cfproxyEnabled: Boolean, cfMediaExperimental: Boolean, customCfDomainEnabled: Boolean, customCfDomain: String, secretKey: String) {
        context.dataStore.edit {
            it[Keys.IS_DC_AUTO] = isDcAuto
            it[Keys.DC1] = dc1
            it[Keys.DC2] = dc2
            it[Keys.DC3] = dc3
            it[Keys.DC4] = dc4
            it[stringPreferencesKey("dc5")] = dc5
            it[stringPreferencesKey("dc203")] = dc203
            it[stringPreferencesKey("dc1m")] = dc1m
            it[stringPreferencesKey("dc2m")] = dc2m
            it[stringPreferencesKey("dc3m")] = dc3m
            it[stringPreferencesKey("dc4m")] = dc4m
            it[stringPreferencesKey("dc5m")] = dc5m
            it[stringPreferencesKey("dc203m")] = dc203m
            it[Keys.IS_EXPERIMENTAL_MODE] = isExperimental
            it[Keys.BIND_IP] = bindIp
            it[Keys.PORT] = port
            it[Keys.POOL_SIZE] = poolSize
            it[Keys.CFPROXY_ENABLED] = cfproxyEnabled
            it[Keys.CF_MEDIA_EXPERIMENTAL] = cfMediaExperimental
            it[Keys.CUSTOM_CF_DOMAIN_ENABLED] = customCfDomainEnabled
            it[Keys.CUSTOM_CF_DOMAIN] = customCfDomain
            it[Keys.SECRET_KEY] = secretKey
        }
    }
}
