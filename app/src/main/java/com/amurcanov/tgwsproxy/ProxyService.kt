package com.amurcanov.tgwsproxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.util.Log
import android.widget.Toast
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.first
import kotlin.time.Duration.Companion.milliseconds
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket

class ProxyService : Service() {

    private var wakeLock: PowerManager.WakeLock? = null
    private var networkManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var networkRefreshJob: Job? = null
    @Volatile private var mobileStrategyJob: Job? = null
    @Volatile private var mobileProbeNetworkId: String? = null
    private var healthWindowAt = 0L
    private var healthErrors = 0L
    private var healthDown = 0.0
    private var lastMobileProbeAt = Long.MIN_VALUE / 2

    private fun isCellularDefault(): Boolean {
        val manager = networkManager
            ?: getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            @Suppress("DEPRECATION")
            return manager.activeNetworkInfo?.type == ConnectivityManager.TYPE_MOBILE
        }
        val cap = manager.activeNetwork?.let { manager.getNetworkCapabilities(it) } ?: return false
        return cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
                !cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                !cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    private fun currentDefaultNetworkId(): String? {
        val manager = networkManager
            ?: getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return null
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            manager.activeNetwork?.toString()
        } else null
    }

    private fun probeOnSameCellularNetwork(): Boolean {
        return mobileStrategyJob?.isActive == true &&
                isCellularDefault() &&
                mobileProbeNetworkId == currentDefaultNetworkId()
    }

    private fun sessionNetworkLabel(): String {
        val manager = networkManager ?: getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return "Unknown"
        val cap = manager.activeNetwork?.let { manager.getNetworkCapabilities(it) } ?: return "Offline"
        return when {
            cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular"
            else -> "Other"
        }
    }

    private fun sessionHeader(worker: String, strategy: String): String =
        "ARCH SESSION event=start version=" + BuildConfig.VERSION_NAME +
            " network=" + sessionNetworkLabel() + " cf_worker=" + worker + " strategy=" + strategy

    private fun observeMobileHealth(raw: String) {
        if (lastBuiltinDpiMode != 0) return
        val now = android.os.SystemClock.elapsedRealtime()
        val errors = listOf("err=", "media_early_close=", "regular_early_close=", "cf_media_short_fail=")
            .sumOf { extractStat(raw, it).toLongOrNull() ?: 0L }
        val down = parseHumanBytes(extractStat(raw, "down="))
        if (!isCellularDefault() || healthWindowAt == 0L || errors < healthErrors || down < healthDown) {
            healthWindowAt = now
            healthErrors = errors
            healthDown = down
            return
        }
        if (now - healthWindowAt < 15_000L) return
        val failures = errors - healthErrors
        val delivered = down - healthDown
        healthWindowAt = now
        healthErrors = errors
        healthDown = down
        if (failures < 3 || delivered >= 4096.0 || now - lastMobileProbeAt < 60_000L ||
            networkRefreshJob?.isActive == true) return
        launchMobileProbe("health", failures, delivered)
    }

    private fun launchMobileProbe(reason: String, failures: Long = 0L, delivered: Double = 0.0) {
        if (lastBuiltinDpiMode != 0) return
        if (mobileStrategyJob?.isActive == true || _mobileStrategyStatus.value.startsWith("manual:")) return
        lastMobileProbeAt = android.os.SystemClock.elapsedRealtime()
        mobileProbeNetworkId = currentDefaultNetworkId()
        val probe = serviceScope.launch(start = CoroutineStart.LAZY) {
            if (!_isRunning.value || stopInProgress || !isCellularDefault()) return@launch
            _mobileStrategyStatus.value = "probing"
            try {
                val status = NativeProxy.autoSelectMobileStrategy() ?: "no_candidate"
                if (isActive && _isRunning.value && !stopInProgress && isCellularDefault()
                    && !_mobileStrategyStatus.value.startsWith("manual:")) {
                    _mobileStrategyStatus.value = status
                }
                Log.i(TAG, "ARCH STRATEGY event=mobile_probe reason=$reason failures=$failures delivered=$delivered result=$status")
            } catch (e: Exception) {
                if (isActive && !_mobileStrategyStatus.value.startsWith("manual:")) _mobileStrategyStatus.value = "probe_failed"
                Log.w(TAG, "ARCH STRATEGY event=mobile_probe_failed type=${e.javaClass.simpleName}")
            }
        }
        mobileStrategyJob = probe
        probe.start()
    }
    @Volatile private var lastNetworkState: String = ""
    @Volatile private var lastDefaultNetwork: String? = null
    @Volatile private var lastTransportFingerprint: String? = null

    // Android can report a VPN with more than one transport. Never use
    // a single prioritized "cellular" label to infer whether a VPN is in use.
    private fun describeNetwork(cap: NetworkCapabilities?): String {
        if (cap == null) return "capabilities=unknown"
        val transports = listOfNotNull(
            "vpn".takeIf { cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN) },
            "wifi".takeIf { cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) },
            "cellular".takeIf { cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) },
            "ethernet".takeIf { cap.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) }
        ).joinToString(",").ifEmpty { "other" }
        return "transports=$transports vpn=${cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}" +
                " not_vpn=${cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)}" +
                " validated=${cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)}" +
                " internet=${cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)}"
    }

    private fun transportFingerprint(id: String, cap: NetworkCapabilities): String {
        return "$id:" + listOf(
            NetworkCapabilities.TRANSPORT_VPN,
            NetworkCapabilities.TRANSPORT_WIFI,
            NetworkCapabilities.TRANSPORT_CELLULAR,
            NetworkCapabilities.TRANSPORT_ETHERNET
        ).joinToString(",") { if (cap.hasTransport(it)) "1" else "0" }
    }

    private fun scheduleNativeNetworkRefresh(reason: String) {
        if (!_isRunning.value || stopInProgress) return
        // Initial callbacks can describe the cellular network already being
        // tested. Do not cancel the job or increment the native network epoch
        // for the same default network. Real changes still invalidate it.
        if (probeOnSameCellularNetwork()) {
            Log.i(TAG, "ARCH NETWORK event=refresh_deferred reason=$reason active_probe=true same_cellular=true")
            return
        }
        val previous = networkRefreshJob
        val refresh = serviceScope.launch(start = CoroutineStart.LAZY) {
            previous?.cancelAndJoin()
            // onAvailable and onCapabilitiesChanged often arrive together.
            // A short loss followed by another default network needs one reset.
            delay(if (reason == "default_network_lost") 900L else 120L)
            ensureActive()
            if (!_isRunning.value || stopInProgress) return@launch
            // A startup probe can begin after this refresh was scheduled.
            if (probeOnSameCellularNetwork()) {
                Log.i(TAG, "ARCH NETWORK event=refresh_deferred reason=$reason active_probe=true same_cellular=true")
                return@launch
            }
            mobileStrategyJob?.cancel()
            mobileStrategyJob = null
            mobileProbeNetworkId = null
            try {
                val cellular = isCellularDefault()
                NativeProxy.setMobileNetwork(cellular)
                healthWindowAt = 0L
                lastMobileProbeAt = Long.MIN_VALUE / 2
                if (!_mobileStrategyStatus.value.startsWith("manual:")) {
                    _mobileStrategyStatus.value = if (cellular) "monitoring" else ""
                }
                val result = NativeProxy.networkChanged()
                Log.i("TgWsProxy", "ARCH NETWORK event=refresh reason=$reason native_result=$result")
                delay(200.milliseconds)
                if (result == 0 && isActive && cellular && isCellularDefault() &&
                    _isRunning.value && !stopInProgress) {
                    launchMobileProbe("network_change")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                Log.w("TgWsProxy", "ARCH NETWORK event=refresh_failed type=${e.javaClass.simpleName}")
            }
        }
        networkRefreshJob = refresh
        previous?.cancel()
        refresh.start()
    }

    private fun registerNetworkDiagnostics() {
        val manager = getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val id = network.toString()
                val previous = lastDefaultNetwork
                lastDefaultNetwork = id
                Log.i("TgWsProxy", "ARCH NETWORK event=available network=$id previous=${previous ?: "none"}")
                if (previous != id && _isRunning.value) {
                    scheduleNativeNetworkRefresh("default_network_changed")
                }
            }

            override fun onLost(network: Network) {
                val id = network.toString()
                Log.i("TgWsProxy", "ARCH NETWORK event=lost network=$id")
                if (lastDefaultNetwork == id) {
                    lastDefaultNetwork = null
                    lastTransportFingerprint = null
                    lastNetworkState = ""
                    scheduleNativeNetworkRefresh("default_network_lost")
                }
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val id = network.toString()
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && lastDefaultNetwork != id) return
                val state = "network=$id " + describeNetwork(caps)
                if (lastNetworkState != state) {
                    lastNetworkState = state
                    Log.i("TgWsProxy", "ARCH NETWORK event=capabilities $state")
                }
                val fingerprint = transportFingerprint(id, caps)
                val previous = lastTransportFingerprint
                lastTransportFingerprint = fingerprint
                if (previous != fingerprint && _isRunning.value) {
                    scheduleNativeNetworkRefresh("transport_changed")
                }
            }
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                manager.registerDefaultNetworkCallback(callback)
            } else {
                manager.registerNetworkCallback(NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(), callback)
            }
            networkManager = manager
            networkCallback = callback
            Log.i("TgWsProxy", "ARCH NETWORK event=registered sdk=${Build.VERSION.SDK_INT}")
        } catch (e: Exception) {
            Log.w("TgWsProxy", "ARCH NETWORK event=register_failed type=${e.javaClass.simpleName}")
        }
    }

    private fun unregisterNetworkDiagnostics() {
        networkRefreshJob?.cancel()
        networkRefreshJob = null
        try {
            networkCallback?.let { networkManager?.unregisterNetworkCallback(it) }
        } catch (e: Exception) {
            Log.w("TgWsProxy", "ARCH NETWORK event=unregister_failed type=${e.javaClass.simpleName}")
        } finally {
            networkCallback = null
            networkManager = null
            lastDefaultNetwork = null
            lastTransportFingerprint = null
        }
    }
    private var lastReportAt = -15000L
    private var statsJob: Job? = null
    private var restartJob: Job? = null
    private var lastNotificationContent: String = ""
    private var lastNotificationAtMs: Long = 0L
    private var notificationStartedAtMs: Long = 0L
    @Volatile
    private var stopInProgress = false
    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    // Saved intent extras for restart on kill / onTaskRemoved
    private var lastBindIp: String = "127.0.0.1"
    private var lastPort: Int = 1443
    private var lastIps: String = ""
    private var lastPoolSize: Int = 4
    @Volatile private var lastBuiltinDpiMode: Int = 0
    private var lastCfEnabled: Boolean = true
    private var lastCfMediaExperimental: Boolean = true
    private var lastCfPriority: Boolean = true
    private var lastCfDomain: String = ""
    private var lastSecretKey: String = ""

    companion object {
        const val ACTION_START = "com.amurcanov.tgwsproxy.START"
        const val ACTION_STOP = "com.amurcanov.tgwsproxy.STOP"
        const val ACTION_RESTART = "com.amurcanov.tgwsproxy.RESTART"
        const val EXTRA_BIND_IP = "EXTRA_BIND_IP"
        const val EXTRA_PORT = "EXTRA_PORT"
        const val EXTRA_IPS = "EXTRA_IPS"
        const val EXTRA_POOL_SIZE = "EXTRA_POOL_SIZE"
        const val EXTRA_CFPROXY_ENABLED = "EXTRA_CFPROXY_ENABLED"
        const val EXTRA_CF_MEDIA_EXPERIMENTAL = "EXTRA_CF_MEDIA_EXPERIMENTAL"
        const val EXTRA_CFPROXY_PRIORITY = "EXTRA_CFPROXY_PRIORITY"
        const val EXTRA_CFPROXY_DOMAIN = "EXTRA_CFPROXY_DOMAIN"
        const val EXTRA_SECRET_KEY = "EXTRA_SECRET_KEY"
        
        private const val NOTIFICATION_ID = 101
        private const val CHANNEL_ID = "TG_WS_Proxy_Service_v4"
        private const val TAG = "ProxyService"

        // Wakelock refresh interval (25 min, re-acquire before 30-min timeout)
        private const val WAKELOCK_TIMEOUT_MS = 30L * 60 * 1000
        private const val WAKELOCK_REFRESH_MS = 25L * 60 * 1000

        // Stats/notification update interval
        private const val STATS_UPDATE_MS = 3_000L
        private const val NOTIFICATION_MIN_UPDATE_MS = 3_000L
        private const val NATIVE_STOP_WAIT_MS = 3_000L

        private val _mobileStrategyStatus = MutableStateFlow("")
        val mobileStrategyStatus: StateFlow<String> = _mobileStrategyStatus
        fun markManualStrategy(id: String) { _mobileStrategyStatus.value = "manual:$id" }

        private val _appliedPersonalWorker = MutableStateFlow("")
        val appliedPersonalWorker: StateFlow<String> = _appliedPersonalWorker

        private val _transferReport = MutableStateFlow("")
        val transferReport: StateFlow<String> = _transferReport
        private val _mediaSummary = MutableStateFlow("")
        val mediaSummary: StateFlow<String> = _mediaSummary
        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning
        private val _isVerifiedRunning = MutableStateFlow(false)
        val isVerifiedRunning: StateFlow<Boolean> = _isVerifiedRunning
    }

    override fun onCreate() {
        super.onCreate()
        // Capture diagnostics throughout the foreground-service lifetime,
        // including when the UI is closed.
        LogManager.startListening()
        createNotificationChannel()
        registerNetworkDiagnostics()
        observePersonalWorkerConfiguration()
    }

    private fun observePersonalWorkerConfiguration() {
        serviceScope.launch {
            combine(SettingsStore(applicationContext).workerConfiguration, isRunning) { config, running ->
                config to running
            }.collectLatest { (config, running) ->
                if (!running || stopInProgress) {
                    _appliedPersonalWorker.value = ""
                    return@collectLatest
                }
                // Do not touch the legacy configuration when no personal
                // Worker has been installed or removed.
                if (config.domain.isBlank() && _appliedPersonalWorker.value.isBlank()) return@collectLatest
                try {
                    NativeProxy.setCfProxyConfig(config.cfEnabled, true, config.domains)
                    NativeProxy.setCfMediaEnabled(config.mediaEnabled)
                    val refreshed = NativeProxy.networkChanged()
                    if (refreshed == 0) {
                        lastCfEnabled = config.cfEnabled
                        lastCfMediaExperimental = config.mediaEnabled
                        lastCfDomain = config.domains
                        _appliedPersonalWorker.value =
                            if (config.cfEnabled && config.mediaEnabled) config.domain else ""
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "Personal Worker configuration failed", e)
                    _appliedPersonalWorker.value = ""
                }
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                // An accepted start creates a fresh session journal in startProxy.
                val bindIp = intent.getStringExtra(EXTRA_BIND_IP) ?: "127.0.0.1"
                val port = intent.getIntExtra(EXTRA_PORT, 1443)
                val ips = intent.getStringExtra(EXTRA_IPS) ?: ""
                val poolSize = intent.getIntExtra(EXTRA_POOL_SIZE, 4)
                val cfEnabled = intent.getBooleanExtra(EXTRA_CFPROXY_ENABLED, true)
                val cfPriority = intent.getBooleanExtra(EXTRA_CFPROXY_PRIORITY, true)
                val cfMediaExperimental = intent.getBooleanExtra(EXTRA_CF_MEDIA_EXPERIMENTAL, true)
                val cfDomain = intent.getStringExtra(EXTRA_CFPROXY_DOMAIN) ?: ""
                val secretKey = intent.getStringExtra(EXTRA_SECRET_KEY) ?: ""
                startProxy(bindIp, port, ips, poolSize, cfEnabled, cfPriority, cfDomain, secretKey, cfMediaExperimental)
            }
            ACTION_STOP -> {
                stopProxy()
            }
            ACTION_RESTART -> {
                restartProxy()
            }
            null -> {
                // Service restarted by system after being killed (START_REDELIVER_INTENT)
                // If we had saved params, try to restart
                if (lastPort > 0 && lastSecretKey.isNotEmpty()) {
                    Log.w(TAG, "Service restarted by system, re-starting proxy")
                    startProxy(lastBindIp, lastPort, lastIps, lastPoolSize, lastCfEnabled, lastCfPriority, lastCfDomain, lastSecretKey, lastCfMediaExperimental)
                } else {
                    stopSelf()
                }
            }
        }
        // START_REDELIVER_INTENT: if the system kills the service, it will restart it
        // and re-deliver the last intent, so we don't lose the config.
        return START_REDELIVER_INTENT
    }

    private fun isPortAvailable(bindIp: String, port: Int): Boolean {
        return try {
            ServerSocket().use { socket ->
                socket.reuseAddress = true
                socket.bind(InetSocketAddress(InetAddress.getByName(bindIp), port))
                true
            }
        } catch (_: Exception) {
            // (Если надо, то тут может быть IOException или SecurityException) (IOException добавляет новый import так что "_", по-моему, лучше)
            return false
        }
    }


    private fun startProxy(bindIp: String, port: Int, ips: String, poolSize: Int = 4,
                           cfEnabled: Boolean = true, cfPriority: Boolean = true,
                           cfDomain: String = "", secretKey: String = "",
                           cfMediaExperimental: Boolean = true) {
        if (_isRunning.value || stopInProgress) return
        val session = LogManager.clearLogs(sessionHeader("pending", "pending"))
        LogManager.startListening()
        _isVerifiedRunning.value = false

        // Save params for restart
        lastBindIp = bindIp
        lastPort = port
        lastIps = ips
        lastPoolSize = poolSize
        lastCfEnabled = cfEnabled
        lastCfMediaExperimental = cfEnabled && cfMediaExperimental
        lastCfPriority = cfPriority
        lastCfDomain = cfDomain
        lastSecretKey = secretKey
        notificationStartedAtMs = System.currentTimeMillis()
        lastNotificationContent = getString(R.string.notification_starting)
        lastNotificationAtMs = notificationStartedAtMs

        val notification = createNotification(lastNotificationContent)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        acquireWakeLock()
        stopInProgress = false
        
        // Start Go proxy in a separate thread with error handling
        Thread({
            val canObtainPort = isPortAvailable(bindIp, port)
            if (!canObtainPort) {
                val str = getString(R.string.port_is_not_available, port)
                LogManager.updateSessionHeader(session, sessionHeader("unknown", "not_started"))
                Log.e(TAG, "Proxy start failed: port unavailable")
                serviceScope.launch(Dispatchers.Main) {
                    Toast.makeText(this@ProxyService, str, Toast.LENGTH_SHORT).show()
                    updateNotification(str, force = true)
                    stopProxy()
                }
                return@Thread
            }

            try {
                val cellular = isCellularDefault()
                NativeProxy.setMobileNetwork(cellular)
                _mobileStrategyStatus.value = if (cellular) "monitoring" else ""
                healthWindowAt = 0L
                lastMobileProbeAt = Long.MIN_VALUE / 2
                val mediaLimit = runBlocking {
                    withTimeout(5000L) { SettingsStore(applicationContext).mobileMediaLimit.first() }
                }
                NativeProxy.setMediaSessionLimit(mediaLimit)
                val directMedia = runBlocking {
                    withTimeout(5000L) { SettingsStore(applicationContext).directMedia.first() }
                }
                NativeProxy.setTelegramMediaTrial(directMedia)
                Log.i(TAG, "ARCH TG_DIRECT event=config enabled=$directMedia cellular=$cellular")
                Log.i(TAG, "ARCH MEDIA event=session_limit mode=$mediaLimit cellular=$cellular")
                NativeProxy.setPoolSize(poolSize)
                NativeProxy.setCfProxyCacheDir(cacheDir.absolutePath)
                // Use persisted configuration before native StartProxy, not
                // potentially stale service intent extras from an earlier run.
                val workerConfig = runBlocking {
                    withTimeout(5000L) { SettingsStore(applicationContext).workerConfiguration.first() }
                }
                NativeProxy.setCfProxyConfig(workerConfig.cfEnabled, cfPriority, workerConfig.domains)
                NativeProxy.setCfMediaEnabled(workerConfig.mediaEnabled)
                lastCfEnabled = workerConfig.cfEnabled
                lastCfMediaExperimental = workerConfig.mediaEnabled
                lastCfDomain = workerConfig.domains
                // Retired transport profiles must never be restored from old preferences.
                if (!NativeProxy.setUpstreamSocks5("", 0) || !NativeProxy.setBuiltinDpiMode(0)) {
                    throw IllegalStateException("Не удалось сбросить транспортные настройки")
                }
                NativeProxy.setDisableSecure(false)
                lastBuiltinDpiMode = 0
                val strategyLabel = "auto"
                val workerStatus = if (workerConfig.domain.isNotBlank()) "configured" else "off"
                LogManager.updateSessionHeader(session, sessionHeader(workerStatus, strategyLabel))
                Log.i(TAG, "ARCH TRANSPORT event=config socks5=off builtin=off http_media=off")
                Log.i(TAG, "ARCH MEDIA_CF event=config enabled=${workerConfig.mediaEnabled} personal_worker=${workerConfig.domain.isNotBlank()}")
                val result = NativeProxy.startProxy(bindIp, port, ips, secretKey, 1)
                if (result == 0) {
                    serviceScope.launch {
                        if (!stopInProgress) {
                            updateRunningState(true)
                            _isVerifiedRunning.value = true
                            updateNotification(getString(R.string.notification_running), force = true)
                            Log.i(TAG, "Proxy ready: listening on port $port")
                            if (isCellularDefault() && lastBuiltinDpiMode == 0) launchMobileProbe("start")
                        }
                    }
                } else {
                    Log.e(TAG, "StartProxy returned error code: $result")
                    serviceScope.launch {
                        updateNotification(getString(R.string.notification_start_error_code, result), force = true)
                        delay(3000.milliseconds)
                        stopProxy()
                    }
                }
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to start proxy via JNA", e)
                serviceScope.launch {
                    updateNotification(getString(R.string.notification_error, e.message ?: ""), force = true)
                    delay(3000.milliseconds)
                    stopProxy()
                }
            }
        }, "ProxyStart").apply {
            isDaemon = true
            start()
        }

                    // Don't stop — it might start slightly later; let the user decide
        // Stats updater. Notification updates are throttled so the system keeps
        // a stable foreground entry instead of constantly reordering it.
        statsJob = serviceScope.launch {
            // WakeLock refresh sub-job: re-acquire before system timeout
            launch {
                while (isActive) {
                    delay(WAKELOCK_REFRESH_MS.milliseconds)
                    refreshWakeLock()
                }
            }

            while (isActive) {
                delay(STATS_UPDATE_MS.milliseconds)
                if (_isRunning.value && !stopInProgress) {
                    try {
                        val rawStats = NativeProxy.getStats() ?: continue
                        observeMobileHealth(rawStats)
                        val report = rawStats.substringAfter(" media_report=", "")
                        if (report.isNotEmpty()) {
                            _transferReport.value = report
                            val time = android.os.SystemClock.elapsedRealtime()
                            if (time - lastReportAt >= 15_000L && !report.contains("\"graph\":[]")) {
                                Log.i(TAG, "ARCH MEDIA event=sample data=$report")
                                lastReportAt = time
                            }
                        }
                        val live = extractStat(rawStats, "media_live=")
                        val waiting = extractStat(rawStats, "media_wait=")
                        val connecting = extractStat(rawStats, "media_connecting=")
                        val pending = extractStat(rawStats, "media_pending=")
                        val speeds = listOf(5, 15, 60).map { seconds ->
                            extractStat(rawStats, "media_bps$seconds=").toLongOrNull() ?: 0L
                        }
                        val rates = speeds.joinToString(" · ") { formatBytes(it.toDouble()) + "/с" }
                        _mediaSummary.value = "В очереди $waiting · подключаются $connecting\nМедиа WS $live · из них ждут ответа $pending\nСредняя скорость за 5 / 15 / 60 с\n$rates"
                        if (live != "0" || waiting != "0" || connecting != "0" || speeds.any { it > 0 }) {
                            Log.i(TAG, "ARCH MEDIA event=rates active=$live waiting=$waiting connecting=$connecting pending=$pending bps5=${speeds[0]} bps15=${speeds[1]} bps60=${speeds[2]}")
                        }
                        val upRaw = extractStat(rawStats, "up=")
                        val downRaw = extractStat(rawStats, "down=")
                        val activeConns = extractStat(rawStats, "active=")
                        
                        val totalBytes = parseHumanBytes(upRaw) + parseHumanBytes(downRaw)
                        val active = activeConns.toIntOrNull() ?: 0
                        val text = getString(R.string.notification_traffic, formatBytes(totalBytes), active)
                        updateNotification(text)
                    } catch (e: Exception) {
                        Log.w(TAG, "Stats update failed", e)
                    }
                }
            }
        }
    }

    private fun updateNotification(content: String, force: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!force) {
            if (content == lastNotificationContent) return
            if (lastNotificationAtMs != 0L && now - lastNotificationAtMs < NOTIFICATION_MIN_UPDATE_MS) return
        }

        lastNotificationContent = content
        lastNotificationAtMs = now
        try {
            val manager = getSystemService(NOTIFICATION_SERVICE) as? NotificationManager
            manager?.notify(NOTIFICATION_ID, createNotification(content))
        } catch (e: Exception) {
            Log.w(TAG, "Failed to update notification", e)
        }
    }

    private fun restartProxy() {
        if (restartJob?.isActive == true) return
        if (lastPort <= 0 || lastSecretKey.isEmpty()) {
            Log.w(TAG, "Restart requested without saved proxy configuration")
            return
        }

        restartJob = serviceScope.launch {
            Log.i(TAG, "Restarting proxy from notification")
            updateNotification(getString(R.string.notification_restarting), force = true)

            statsJob?.cancel()
            statsJob = null

            requestNativeStop("restart")
            releaseWakeLock()
            updateRunningState(false)
            delay(350.milliseconds)

            startProxy(
                bindIp = lastBindIp,
                port = lastPort,
                ips = lastIps,
                poolSize = lastPoolSize,
                cfEnabled = lastCfEnabled,
                cfMediaExperimental = lastCfMediaExperimental,
                cfPriority = lastCfPriority,
                cfDomain = lastCfDomain,
                secretKey = lastSecretKey
            )
        }
    }

    private fun extractStat(stats: String, key: String): String {
        val idx = stats.indexOf(key)
        if (idx == -1) return "0B"
        val start = idx + key.length
        val end = stats.indexOf(" ", start)
        return if (end == -1) stats.substring(start) else stats.substring(start, end)
    }
    
    private fun parseHumanBytes(s: String): Double {
        val num = s.replace(Regex("[^0-9.]"), "").toDoubleOrNull() ?: 0.0
        return when {
            s.endsWith("TB") -> num * 1024.0 * 1024 * 1024 * 1024
            s.endsWith("GB") -> num * 1024.0 * 1024 * 1024
            s.endsWith("MB") -> num * 1024.0 * 1024
            s.endsWith("KB") -> num * 1024.0
            else -> num
        }
    }
    
    private fun formatBytes(bytes: Double): String {
        if (bytes < 1024) return "%.0fB".format(bytes)
        if (bytes < 1024 * 1024) return "%.1fKB".format(bytes / 1024)
        if (bytes < 1024 * 1024 * 1024) return "%.1fMB".format(bytes / (1024 * 1024))
        return "%.2fGB".format(bytes / (1024 * 1024 * 1024))
    }

    private fun stopProxy() {
        if (stopInProgress) return
        stopInProgress = true
        restartJob?.cancel()
        restartJob = null
        statsJob?.cancel()
        statsJob = null
        serviceScope.launch {
            updateNotification(getString(R.string.notification_stopping), force = true)
            requestNativeStop("stop")
            releaseWakeLock()
            updateRunningState(false)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
            stopSelf()
        }
    }

    private suspend fun requestNativeStop(reason: String): Boolean {
        val completed = CompletableDeferred<Unit>()
        Thread({
            try {
                NativeProxy.stopProxy()
            } catch (e: Exception) {
                Log.w(TAG, "StopProxy failed during $reason", e)
            } finally {
                completed.complete(Unit)
            }
        }, "ProxyStop-$reason").apply {
            isDaemon = true
            start()
        }

        val finished = withTimeoutOrNull(NATIVE_STOP_WAIT_MS.milliseconds) {
            completed.await()
            true
        } ?: false

        if (!finished) {
            Log.w(TAG, "Native stop is still running after ${NATIVE_STOP_WAIT_MS}ms during $reason")
        }
        return finished
    }

    /**
     * Called when the user swipes the app from recents.
     * Without this, the service would be killed on many OEM Androids.
     */
    override fun onTaskRemoved(rootIntent: Intent?) {
        super.onTaskRemoved(rootIntent)
        if (_isRunning.value) {
            Log.w(TAG, "onTaskRemoved: proxy is running, service stays alive")
            // The service continues because stopWithTask=false in manifest
            // No action needed — the service keeps running.
        }
    }

    private fun acquireWakeLock() {
        try {
            val powerManager = getSystemService(POWER_SERVICE) as PowerManager
            wakeLock = powerManager.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK,
                "TgWsProxy::ServiceWakeLock"
            ).apply {
                // Acquire with timeout. System may ignore indefinite wakelocks.
                acquire(WAKELOCK_TIMEOUT_MS)
            }
            Log.d(TAG, "WakeLock acquired (${WAKELOCK_TIMEOUT_MS / 60000}min)")
        } catch (e: Exception) {
            Log.w(TAG, "Failed to acquire WakeLock", e)
        }
    }

    /**
     * Periodically refresh wakelock to prevent system from expiring it.
     */
    private fun refreshWakeLock() {
        try {
            wakeLock?.let {
                if (it.isHeld) {
                    it.release()
                }
            }
            val powerManager = getSystemService(POWER_SERVICE) as PowerManager
            wakeLock = powerManager.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK,
                "TgWsProxy::ServiceWakeLock"
            ).apply {
                acquire(WAKELOCK_TIMEOUT_MS)
            }
            Log.d(TAG, "WakeLock refreshed")
        } catch (e: Exception) {
            Log.w(TAG, "Failed to refresh WakeLock", e)
        }
    }

    private fun releaseWakeLock() {
        try {
            wakeLock?.let {
                if (it.isHeld) {
                    it.release()
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to release WakeLock", e)
        }
        wakeLock = null
    }

    private fun updateRunningState(isRunning: Boolean) {
        if (isRunning) {
            _transferReport.value = ""
            lastReportAt = -15000L
        }
        _isRunning.value = isRunning
        if (!isRunning) {
            _mediaSummary.value = ""
            _appliedPersonalWorker.value = ""
            _isVerifiedRunning.value = false
            mobileStrategyJob?.cancel()
            mobileStrategyJob = null
            mobileProbeNetworkId = null
            _mobileStrategyStatus.value = ""
            healthWindowAt = 0L
        }
        ProxyTileService.requestSync(this)
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val serviceChannel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.notification_channel_description)
                setShowBadge(false)
                setSound(null, null)
                enableVibration(false)
                enableLights(false)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            }
            val manager = getSystemService(NOTIFICATION_SERVICE) as? NotificationManager
            manager?.createNotificationChannel(serviceChannel)
        }
    }

    private fun createNotification(content: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPendingIntent = PendingIntent.getActivity(
            this, 1, openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, ProxyService::class.java).apply {
            action = ACTION_STOP
        }
        val restartIntent = Intent(this, ProxyService::class.java).apply {
            action = ACTION_RESTART
        }
        val restartPendingIntent = PendingIntent.getService(
            this, 2, restartIntent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopPendingIntent = PendingIntent.getService(
            this, 0, stopIntent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Telegram WS Proxy")
            .setContentText(content)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(openPendingIntent) // Tap notification → open app
            .addAction(android.R.drawable.ic_popup_sync, getString(R.string.notification_restart), restartPendingIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, getString(R.string.notification_disconnect), stopPendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setWhen(notificationStartedAtMs.takeIf { it > 0L } ?: System.currentTimeMillis())
            .setShowWhen(false)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    override fun onDestroy() {
        unregisterNetworkDiagnostics()
        restartJob?.cancel()
        restartJob = null
        statsJob?.cancel()
        statsJob = null
        releaseWakeLock()
        if (_isRunning.value) {
            updateRunningState(false)
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? {
        return null
    }
}
