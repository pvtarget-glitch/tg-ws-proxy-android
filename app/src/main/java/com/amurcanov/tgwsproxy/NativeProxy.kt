package com.amurcanov.tgwsproxy

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer

interface ProxyLibrary : Library {
    companion object {
        val INSTANCE = Native.load("tgwsproxy", ProxyLibrary::class.java) as ProxyLibrary
    }

    fun StartProxy(host: String, port: Int, dcIps: String, secret: String, verbose: Int): Int
    fun StopProxy(): Int
    fun NetworkChanged(): Int
    fun SetMobileNetwork(v: Int)
    fun AutoSelectMobileStrategy(): Pointer?
    fun SetMediaSessionLimit(limit: Int)
    fun SetPoolSize(size: Int)
    fun SetBufferSizeKb(kb: Int)
    fun SetCfProxyCacheDir(cacheDir: String)
    fun SetCfProxyConfig(enabled: Int, priority: Int, userDomain: String)
    fun SetTelegramMediaTrial(enabled: Int)
    fun SetCfMediaEnabled(enabled: Int)
    fun SetCfWorkerDomains(domains: String)
    fun SetUpstreamSocks5(addr: String, mode: Int): Int
    fun SetBuiltinDpiMode(mode: Int): Int
    fun SetFakeTlsDomain(domain: String)
    fun SetDisableSecure(v: Int)
    fun SetForceTestDc(v: Int)
    fun SetProxyProtocol(v: Int)
    fun GetSecretWithPrefix(): Pointer?
    fun GetStats(): Pointer?
    fun ProbeRoutesJSON(): Pointer?
    fun ProbeCfWorkerJSON(domain: String): Pointer?
    fun AutoDetectStrategy(): Pointer?
    fun ApplyStrategy(strategyId: String): Int
    fun ResetNetworkPools(): Int
    fun FreeString(p: Pointer)
}

object NativeProxy {
    fun startProxy(host: String, port: Int, dcIps: String, secret: String, verbose: Int): Int {
        return ProxyLibrary.INSTANCE.StartProxy(host, port, dcIps, secret, verbose)
    }

    fun stopProxy(): Int {
        return ProxyLibrary.INSTANCE.StopProxy()
    }

    fun networkChanged(): Int {
        return ProxyLibrary.INSTANCE.NetworkChanged()
    }

    fun resetNetworkPools(): Int = ProxyLibrary.INSTANCE.ResetNetworkPools()

    fun setMobileNetwork(mobile: Boolean) = ProxyLibrary.INSTANCE.SetMobileNetwork(if (mobile) 1 else 0)

    fun autoSelectMobileStrategy(): String? {
        val ptr = ProxyLibrary.INSTANCE.AutoSelectMobileStrategy() ?: return null
        return try { ptr.getString(0) } finally { ProxyLibrary.INSTANCE.FreeString(ptr) }
    }

    /** Six independent HTTP upgrade checks; never auto-applies the winner. */
    fun autoDetectStrategy(): String? {
        val ptr = ProxyLibrary.INSTANCE.AutoDetectStrategy() ?: return null
        return try { ptr.getString(0) } finally { ProxyLibrary.INSTANCE.FreeString(ptr) }
    }

    /** Manually apply one known transport profile; 1=success, 0=invalid. */
    fun applyStrategy(id: String): Boolean =
        ProxyLibrary.INSTANCE.ApplyStrategy(id) == 1

    fun setMediaSessionLimit(limit: Int) = ProxyLibrary.INSTANCE.SetMediaSessionLimit(limit)

    fun setPoolSize(size: Int) {
        ProxyLibrary.INSTANCE.SetPoolSize(size)
    }

    fun setBufferSizeKb(kb: Int) {
        ProxyLibrary.INSTANCE.SetBufferSizeKb(kb)
    }

    fun setCfProxyCacheDir(cacheDir: String) {
        ProxyLibrary.INSTANCE.SetCfProxyCacheDir(cacheDir)
    }

    fun setCfProxyConfig(enabled: Boolean, priority: Boolean, userDomain: String) {
        ProxyLibrary.INSTANCE.SetCfProxyConfig(
            if (enabled) 1 else 0,
            if (priority) 1 else 0,
            userDomain
        )
    }

    fun setTelegramMediaTrial(enabled: Boolean) {
        ProxyLibrary.INSTANCE.SetTelegramMediaTrial(if (enabled) 1 else 0)
    }

    fun setCfMediaEnabled(enabled: Boolean) {
        ProxyLibrary.INSTANCE.SetCfMediaEnabled(if (enabled) 1 else 0)
    }

    fun setBuiltinDpiMode(mode: Int): Boolean = ProxyLibrary.INSTANCE.SetBuiltinDpiMode(mode) == 1

    fun setUpstreamSocks5(addr: String, mode: Int): Boolean =
        ProxyLibrary.INSTANCE.SetUpstreamSocks5(addr, mode) == 1

    fun setCfWorkerDomains(domains: String) {
        ProxyLibrary.INSTANCE.SetCfWorkerDomains(domains)
    }

    fun setFakeTlsDomain(domain: String) {
        ProxyLibrary.INSTANCE.SetFakeTlsDomain(domain)
    }

    fun setDisableSecure(v: Boolean) {
        ProxyLibrary.INSTANCE.SetDisableSecure(if (v) 1 else 0)
    }

    fun setForceTestDc(v: Boolean) {
        ProxyLibrary.INSTANCE.SetForceTestDc(if (v) 1 else 0)
    }

    fun setProxyProtocol(v: Boolean) {
        ProxyLibrary.INSTANCE.SetProxyProtocol(if (v) 1 else 0)
    }

    /** Returns the full secret with correct prefix (dd or ee+domain_hex) */
    fun getSecretWithPrefix(): String? {
        val ptr = ProxyLibrary.INSTANCE.GetSecretWithPrefix() ?: return null
        val res = ptr.getString(0)
        ProxyLibrary.INSTANCE.FreeString(ptr)
        return res
    }

    fun getStats(): String? {
        val ptr = ProxyLibrary.INSTANCE.GetStats() ?: return null
        return try { ptr.getString(0) } finally { ProxyLibrary.INSTANCE.FreeString(ptr) }
    }

    /** WebSocket reachability only; does not establish media download health.
     * Call from Dispatchers.IO to keep the Android UI responsive.
     */
    fun probeCfWorkerJson(domain: String): String? {
        val ptr = ProxyLibrary.INSTANCE.ProbeCfWorkerJSON(domain) ?: return null
        return try { ptr.getString(0) } finally { ProxyLibrary.INSTANCE.FreeString(ptr) }
    }

    fun probeRoutesJson(): String? {
        val ptr = ProxyLibrary.INSTANCE.ProbeRoutesJSON() ?: return null
        return try { ptr.getString(0) } finally { ProxyLibrary.INSTANCE.FreeString(ptr) }
    }
}
