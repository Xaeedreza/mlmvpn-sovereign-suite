package com.mlmvpn.scanner.engines.direct

import android.content.Context
import android.util.Log
import androidx.preference.PreferenceManager
import com.mlmvpn.scanner.MyVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Dual-Core Server-Free Anti-DPI & Emergency DNSTT Engine («اتصال مستقیم بی‌سرور + بای‌دی‌پی‌آی آزاد»).
 *
 * Unites three standalone native Android PIE binaries inside Parseh:
 *  1. SHROUDLY (`libmlmdirect.so`, port 20860): 9 packet-shaping techniques + 20-combo per-domain auto-learner.
 *  2. BYEDPI   (`libbyedpi.so`, port 20865): Open-source CiaDPI v0.17.3 (Disorder, TLSRec, OOB, Torst auto-trigger).
 *  3. DNSTT    (`libdnstt.so`, port 20868): Emergency DNS-over-HTTPS / UDP tunnel for total blackout conditions.
 *
 * Runs either as Full Device VPN (via MyVpnService -> local SOCKS5 + Anti-Sanction DoH, with our app UID
 * excluded from tun0 so reshaped packets egress directly on the physical interface) or as Local SOCKS5 Proxy.
 */
object DirectDpiEngine {

    private const val TAG = "DirectDpiEngine"
    const val NODE_ID = "__parseh_direct_dpi__"

    enum class CoreKind(val id: String, val libName: String, val socksPort: Int, val titleFa: String, val subtitleFa: String) {
        SHROUDLY(
            "shroudly",
            "libmlmdirect.so",
            20860,
            "هستهٔ هوشمند مستقیم (Shroudly Auto-DPI)",
            "یادگیری خودکار بیش از ۲۰ روش برش TLS و TCP به تفکیک هر سایت بدون نیاز به سرور",
        ),
        BYEDPI(
            "byedpi",
            "libbyedpi.so",
            20865,
            "هستهٔ اپن‌سورس ByeDPI (CiaDPI v0.17.3)",
            "موتور آزاد ضد فیلتر با Disorder، برش رکورد TLS، بایت OOB و تشخیص خودکار ریست",
        ),
        DNSTT(
            "dnstt",
            "libdnstt.so",
            20868,
            "تانل اضطراری DNS (DNSTT DoH/UDP)",
            "عبور ترافیک از دل کوئری‌های DNS رمزنگاری‌شده برای شرایط قطع کامل اینترنت بین‌الملل",
        );

        companion object {
            fun byId(id: String?): CoreKind = entries.firstOrNull { it.id == id } ?: SHROUDLY
        }
    }

    data class Technique(val id: String, val spec: String, val auto: Boolean, val titleFa: String, val hintFa: String)

    val SHROUDLY_TECHNIQUES = listOf(
        Technique("auto", "split(sni)", true, "خودکار هوشمند (پیشنهادی)", "برای هر سایت مسدود بیش از ۲۰ ترکیب را می‌آزماید و روش موفق را به خاطر می‌سپارد"),
        Technique("tlsrec-sni-end", "tlsrec(sni_end-1)", false, "دو رکورد TLS (برش انتهای SNI)", "مؤثرترین روش بازگشایی یوتیوب و سرویس‌های گوگل روی خطوط ایران"),
        Technique("tlsrec-sni", "tlsrec(sni+1)", false, "دو رکورد TLS (برش ابتدای SNI)", "مخصوص فایروال‌هایی که بسته‌های TCP را سرهم می‌کنند"),
        Technique("split-tlsrec", "split(1),tlsrec(sni+1)", false, "ترکیب برش TCP + دو رکورد TLS", "دولایه برای اپراتورهای همراه اول و ایرانسل"),
        Technique("disorder-sni", "disorder(sni)", false, "ارسال وارونهٔ قطعات (Disorder)", "سرور قطعات را مرتب می‌کند اما فیلتر بی‌حافظه گیج می‌شود"),
        Technique("oob-sni", "oob(sni+1)", false, "تزریق بایت خارج از باند (OOB)", "عبور از DPI با اشاره‌گر Urgent TCP"),
        Technique("multisplit", "split(1),split(sni_mid),split(sni_end)", false, "چند برش پیاپی روی نام دامنه", "تقسیم نام سایت به سه قطعه مجزا"),
    )

    data class ByeDpiPreset(val id: String, val titleFa: String, val args: List<String>)

    val BYEDPI_PRESETS = listOf(
        ByeDpiPreset("torst_tlsrec", "تشخیص خودکار + برش TLS و Disorder (پیشنهادی)", listOf("--disorder", "1", "--tlsrec", "1+s", "--auto=torst", "--disorder", "3+s")),
        ByeDpiPreset("oob_split", "برش SNI + بایت خارج از باند (OOB)", listOf("--oob", "1+s", "--tlsrec", "2+s")),
        ByeDpiPreset("multisplit_tls", "برش چندگانه هدر TLS (سازگار با مخابرات)", listOf("--split", "1", "--split", "3+s", "--tlsrec", "1+s")),
    )

    data class LiveState(
        val running: Boolean = false,
        val proxyOnly: Boolean = false,
        val activeCore: CoreKind = CoreKind.SHROUDLY,
        val techniqueId: String = "auto",
        val byePresetId: String = "torst_tlsrec",
        val quicDrop: Boolean = true,
        val openedSites: Int = 0,
        val blockedSites: Int = 0,
        val learnedCount: Int = 0,
        val activeConns: Int = 0,
        val bytesUp: Long = 0L,
        val bytesDown: Long = 0L,
        val statusText: String = "آماده اتصال مستقیم بدون سرور",
        val logs: List<String> = emptyList(),
        val error: String? = null,
    )

    private const val PREF_CORE = "parseh_direct_core"
    private const val PREF_TECH = "parseh_direct_tech"
    private const val PREF_BYE_PRESET = "parseh_direct_bye_preset"
    private const val PREF_PROXY_ONLY = "parseh_direct_proxy_only"
    private const val PREF_QUIC_DROP = "parseh_direct_quic_drop"
    private const val PREF_DNSTT_DOMAIN = "parseh_dnstt_domain"
    private const val PREF_DNSTT_PUBKEY = "parseh_dnstt_pubkey"
    private const val PREF_DNSTT_DOH = "parseh_dnstt_doh"

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _state = MutableStateFlow(LiveState())
    val state: StateFlow<LiveState> = _state.asStateFlow()

    @Volatile private var proc: Process? = null
    private var statsJob: Job? = null
    private var vpnWatchJob: Job? = null

    fun initPrefs(context: Context) {
        val p = PreferenceManager.getDefaultSharedPreferences(context)
        val learned = readLearnedMap(context).size
        _state.update {
            it.copy(
                activeCore = CoreKind.byId(p.getString(PREF_CORE, CoreKind.SHROUDLY.id)),
                techniqueId = p.getString(PREF_TECH, "auto") ?: "auto",
                byePresetId = p.getString(PREF_BYE_PRESET, "torst_tlsrec") ?: "torst_tlsrec",
                proxyOnly = p.getBoolean(PREF_PROXY_ONLY, false),
                quicDrop = p.getBoolean(PREF_QUIC_DROP, true),
                learnedCount = learned,
            )
        }
    }

    fun isBinaryAvailable(context: Context, core: CoreKind): Boolean =
        File(context.applicationInfo.nativeLibraryDir, core.libName).isFile

    fun setCore(context: Context, core: CoreKind) {
        PreferenceManager.getDefaultSharedPreferences(context).edit().putString(PREF_CORE, core.id).apply()
        _state.update { it.copy(activeCore = core) }
    }

    fun setTechnique(context: Context, id: String) {
        PreferenceManager.getDefaultSharedPreferences(context).edit().putString(PREF_TECH, id).apply()
        _state.update { it.copy(techniqueId = id) }
    }

    fun setByePreset(context: Context, id: String) {
        PreferenceManager.getDefaultSharedPreferences(context).edit().putString(PREF_BYE_PRESET, id).apply()
        _state.update { it.copy(byePresetId = id) }
    }

    fun setProxyOnly(context: Context, proxyOnly: Boolean) {
        PreferenceManager.getDefaultSharedPreferences(context).edit().putBoolean(PREF_PROXY_ONLY, proxyOnly).apply()
        _state.update { it.copy(proxyOnly = proxyOnly) }
    }

    fun setQuicDrop(context: Context, enabled: Boolean) {
        PreferenceManager.getDefaultSharedPreferences(context).edit().putBoolean(PREF_QUIC_DROP, enabled).apply()
        _state.update { it.copy(quicDrop = enabled) }
    }

    fun getDnsttConfig(context: Context): Triple<String, String, String> {
        val p = PreferenceManager.getDefaultSharedPreferences(context)
        return Triple(
            p.getString(PREF_DNSTT_DOMAIN, "") ?: "",
            p.getString(PREF_DNSTT_PUBKEY, "") ?: "",
            p.getString(PREF_DNSTT_DOH, "https://1.1.1.1/dns-query") ?: "https://1.1.1.1/dns-query",
        )
    }

    fun setDnsttConfig(context: Context, domain: String, pubkey: String, dohUrl: String) {
        PreferenceManager.getDefaultSharedPreferences(context).edit()
            .putString(PREF_DNSTT_DOMAIN, domain.trim())
            .putString(PREF_DNSTT_PUBKEY, pubkey.trim())
            .putString(PREF_DNSTT_DOH, dohUrl.trim().ifEmpty { "https://1.1.1.1/dns-query" })
            .apply()
    }

    private fun learnedFile(context: Context): File =
        File(context.filesDir, "direct_dpi_learned.json")

    private fun readLearnedMap(context: Context): MutableMap<String, String> {
        val map = LinkedHashMap<String, String>()
        runCatching {
            val f = learnedFile(context)
            if (f.isFile) {
                val obj = JSONObject(f.readText())
                for (k in obj.keys()) map[k] = obj.optString(k)
            }
        }
        return map
    }

    private fun saveLearned(context: Context, host: String, strategy: String) {
        if (host.isBlank() || strategy.isBlank()) return
        runCatching {
            val map = readLearnedMap(context)
            map.remove(host)
            map[host] = strategy
            while (map.size > 250) map.remove(map.keys.first())
            val obj = JSONObject()
            for ((k, v) in map) obj.put(k, v)
            learnedFile(context).writeText(obj.toString())
            _state.update { it.copy(learnedCount = map.size) }
        }
    }

    fun clearLearned(context: Context) {
        runCatching { learnedFile(context).delete() }
        _state.update { it.copy(learnedCount = 0) }
        appendLog("حافظهٔ روش‌های یادگرفته‌شده پاک شد.")
    }

    private fun appendLog(msg: String) {
        val stamp = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())
        _state.update { cur ->
            val updated = (listOf("[$stamp] $msg") + cur.logs).take(120)
            cur.copy(logs = updated)
        }
    }

    private fun readBlockIps(context: Context): List<String> = runCatching {
        context.assets.open("direct/block-ips.txt").bufferedReader().useLines { lines ->
            lines.map { it.substringBefore('#').trim() }
                .filter { it.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$""")) }
                .take(40)
                .toList()
        }
    }.getOrDefault(listOf("10.10.34.34", "10.10.34.35", "10.10.34.36"))

    /**
     * Spawns the chosen native anti-DPI binary and waits until its local SOCKS5 port accepts connections.
     * Returns an Xray JSON config string pointing at `127.0.0.1:<socksPort>` when Full VPN mode is requested,
     * or `null` in Proxy-Only mode (or throws on error).
     */
    suspend fun startEngineProcess(context: Context, localXrayPort: Int): String? = withContext(Dispatchers.IO) {
        stopProcessOnly()
        initPrefs(context)
        val cur = _state.value
        val core = cur.activeCore
        val bin = File(context.applicationInfo.nativeLibraryDir, core.libName)
        if (!bin.isFile) {
            val err = "فایل هستهٔ بومی (${core.libName}) روی این معماری یافت نشد."
            _state.update { it.copy(error = err, running = false) }
            throw IllegalStateException(err)
        }

        val cmd = ArrayList<String>()
        cmd.add(bin.absolutePath)

        when (core) {
            CoreKind.SHROUDLY -> {
                val tech = SHROUDLY_TECHNIQUES.firstOrNull { it.id == cur.techniqueId } ?: SHROUDLY_TECHNIQUES.first()
                cmd.addAll(listOf("--listen", "127.0.0.1", "--port", core.socksPort.toString(), "--strategy", tech.spec))
                if (tech.auto) cmd.add("--auto")
                if (cur.quicDrop) cmd.add("--drop-quic")
                for (bip in readBlockIps(context)) {
                    cmd.add("--block-ip")
                    cmd.add(bip)
                }
                appendLog("راه‌اندازی Shroudly با استراتژی: ${tech.titleFa}")
            }
            CoreKind.BYEDPI -> {
                val preset = BYEDPI_PRESETS.firstOrNull { it.id == cur.byePresetId } ?: BYEDPI_PRESETS.first()
                cmd.addAll(listOf("--ip", "127.0.0.1", "--port", core.socksPort.toString()))
                cmd.addAll(preset.args)
                appendLog("راه‌اندازی ByeDPI آزاد (${preset.titleFa}) روی پورت ${core.socksPort}")
            }
            CoreKind.DNSTT -> {
                val (dom, pub, doh) = getDnsttConfig(context)
                if (dom.isBlank() || pub.isBlank()) {
                    val err = "برای تانل DNSTT، دامنهٔ NS و کلید عمومی سرور را وارد کنید."
                    _state.update { it.copy(error = err, running = false) }
                    throw IllegalArgumentException(err)
                }
                cmd.addAll(listOf("-doh", doh, "-pubkey", pub, dom, "127.0.0.1:${core.socksPort}"))
                appendLog("راه‌اندازی تانل DNSTT روی $dom (پورت ${core.socksPort})")
            }
        }

        val child = ProcessBuilder(cmd)
            .directory(context.filesDir)
            .redirectErrorStream(false)
            .start()
        proc = child

        // Monitor stdout asynchronously
        scope.launch {
            runCatching {
                BufferedReader(InputStreamReader(child.inputStream, Charsets.UTF_8)).useLines { lines ->
                    for (raw in lines) {
                        val line = raw.trim()
                        if (line.isEmpty()) continue
                        if (core == CoreKind.SHROUDLY && line.startsWith("{")) {
                            handleShroudlyEvent(context, line)
                        } else {
                            appendLog(line.take(160))
                        }
                    }
                }
            }
        }

        // Wait up to 6 seconds for SOCKS5 listener to come online
        var ready = false
        val deadline = System.currentTimeMillis() + 6000L
        while (System.currentTimeMillis() < deadline) {
            if (!child.isAlive) break
            try {
                Socket().use { s -> s.connect(InetSocketAddress("127.0.0.1", core.socksPort), 350) }
                ready = true
                break
            } catch (_: Exception) {
                delay(180)
            }
        }

        if (!ready) {
            runCatching { child.destroyForcibly() }
            proc = null
            val err = "موتور ${core.titleFa} در زمان مقرر روی پورت ${core.socksPort} آماده نشد."
            _state.update { it.copy(running = false, error = err, statusText = err) }
            throw IllegalStateException(err)
        }

        if (core == CoreKind.SHROUDLY) {
            // Replay learned strategies & start 2s STATS polling
            runCatching {
                val learned = readLearnedMap(context)
                if (learned.isNotEmpty()) {
                    val out = child.outputStream
                    for ((h, s) in learned) {
                        out.write("LEARN $h $s 60\n".toByteArray(Charsets.UTF_8))
                    }
                    out.flush()
                    appendLog("استراتژی ${learned.size} دامنه از حافظه بازیابی شد.")
                }
            }
            statsJob?.cancel()
            statsJob = scope.launch {
                while (isActive && proc === child && child.isAlive) {
                    runCatching {
                        child.outputStream.write("STATS\n".toByteArray(Charsets.UTF_8))
                        child.outputStream.flush()
                    }
                    delay(2000)
                }
            }
        }

        _state.update {
            it.copy(
                running = true,
                error = null,
                openedSites = 0,
                blockedSites = 0,
                statusText = if (cur.proxyOnly)
                    "پروکسی محلی فعال است (SOCKS5 127.0.0.1:${core.socksPort})"
                else
                    "متصل • عبور مستقیم بدون سرور (${core.titleFa})",
            )
        }

        if (cur.proxyOnly) {
            return@withContext null
        }

        // Watch MyVpnService so if the user disconnects from notification or switches engine, we stop child process cleanly
        vpnWatchJob?.cancel()
        vpnWatchJob = scope.launch {
            delay(4000)
            MyVpnService.connectedNodeIdFlow.collect { activeId ->
                if (_state.value.running && !_state.value.proxyOnly && activeId != NODE_ID && MyVpnService.connectionPhaseFlow.value != MyVpnService.Phase.CONNECTING) {
                    stopProcessOnly()
                }
            }
        }

        buildSocksBridgeXrayConfig(
            localPort = localXrayPort,
            engineSocksPort = core.socksPort,
            dropQuic = cur.quicDrop,
        )
    }

    private fun handleShroudlyEvent(context: Context, line: String) {
        val ev = runCatching { JSONObject(line) }.getOrNull() ?: return
        when (ev.optString("type")) {
            "stats" -> {
                _state.update {
                    it.copy(
                        activeConns = ev.optInt("conns_active", 0),
                        bytesUp = ev.optLong("bytes_up", 0L),
                        bytesDown = ev.optLong("bytes_down", 0L),
                    )
                }
            }
            "bypass" -> {
                val host = ev.optString("host")
                val strat = ev.optString("strategy")
                val tries = ev.optInt("attempts", 1)
                saveLearned(context, host, strat)
                _state.update { it.copy(openedSites = it.openedSites + 1) }
                appendLog("$host باز شد ← روش «$strat» ($tries تلاش)")
            }
            "blocked" -> {
                val host = ev.optString("host")
                _state.update { it.copy(blockedSites = it.blockedSites + 1) }
                appendLog("$host: با برش بسته باز نشد (احتمالاً IP سرور مسدود یا تحریمی است)")
            }
            "error" -> {
                appendLog("هشدار هسته: ${ev.optString("msg")}")
            }
        }
    }

    private fun buildSocksBridgeXrayConfig(localPort: Int, engineSocksPort: Int, dropQuic: Boolean): String {
        val json = JSONObject()
        json.put("log", JSONObject().put("loglevel", "warning"))

        val inbounds = JSONArray()
        inbounds.put(JSONObject().apply {
            put("port", localPort)
            put("listen", "127.0.0.1")
            put("protocol", "mixed")
            put("tag", "socks")
            put("settings", JSONObject().apply { put("auth", "noauth"); put("udp", true) })
            put("sniffing", JSONObject().apply {
                put("enabled", true)
                put("destOverride", JSONArray().put("http").put("tls"))
                put("routeOnly", true)
            })
        })
        inbounds.put(JSONObject().apply {
            put("port", localPort + 10000)
            put("listen", "127.0.0.1")
            put("protocol", "http")
            put("tag", "http")
        })
        json.put("inbounds", inbounds)

        val outbounds = JSONArray()
        outbounds.put(JSONObject().apply {
            put("tag", "proxy")
            put("protocol", "socks")
            put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().apply {
                put("address", "127.0.0.1")
                put("port", engineSocksPort)
            })))
        })
        outbounds.put(JSONObject().apply {
            put("tag", "direct")
            put("protocol", "freedom")
            put("settings", JSONObject().put("domainStrategy", "UseIP"))
        })
        outbounds.put(JSONObject().apply {
            put("tag", "block")
            put("protocol", "blackhole")
        })
        outbounds.put(JSONObject().apply {
            put("tag", "dns-out")
            put("protocol", "dns")
        })
        json.put("outbounds", outbounds)

        // Encrypted DoH DNS + Default Anti-Sanction DoH (Shecan & 403.online) when enabled
        val dnsServers = JSONArray()
        if (com.mlmvpn.scanner.engines.sanction.DefaultSanctionShield.enabled) {
            dnsServers.put(JSONObject().apply {
                put("address", "https://free.shecan.ir/dns-query")
                put("domains", com.mlmvpn.scanner.engines.sanction.DefaultSanctionShield.xrayDomainMatchersJson())
                put("tag", "doh-sanction-1")
            })
            dnsServers.put(JSONObject().apply {
                put("address", "https://dns.403.online/dns-query")
                put("domains", com.mlmvpn.scanner.engines.sanction.DefaultSanctionShield.xrayDomainMatchersJson())
                put("tag", "doh-sanction-2")
            })
        }
        dnsServers.put(JSONObject().apply {
            put("address", "https://1.1.1.1/dns-query")
            put("tag", "doh-cf")
        })
        dnsServers.put(JSONObject().apply {
            put("address", "https://free.shecan.ir/dns-query")
            put("domains", JSONArray().put("geosite:category-ir").put("regexp:.*\\.ir$"))
        })
        dnsServers.put("8.8.8.8")
        json.put("dns", JSONObject().put("servers", dnsServers))

        val rules = JSONArray()
        rules.put(JSONObject().apply {
            put("type", "field"); put("port", 53); put("outboundTag", "dns-out")
        })
        rules.put(JSONObject().apply {
            put("type", "field"); put("inboundTag", JSONArray().put("doh-cf")); put("outboundTag", "direct")
        })
        if (dropQuic) {
            rules.put(JSONObject().apply {
                put("type", "field"); put("network", "udp"); put("port", 443); put("outboundTag", "block")
            })
        }
        rules.put(JSONObject().apply {
            put("type", "field")
            put("domain", JSONArray().put("geosite:category-ir").put("regexp:.*\\.ir$"))
            put("outboundTag", "direct")
        })
        rules.put(JSONObject().apply {
            put("type", "field"); put("port", "0-65535"); put("outboundTag", "proxy")
        })
        json.put("routing", JSONObject().apply {
            put("domainStrategy", "AsIs")
            put("rules", rules)
        })
        return json.toString()
    }

    fun stopProcessOnly() {
        statsJob?.cancel()
        statsJob = null
        vpnWatchJob?.cancel()
        vpnWatchJob = null
        val p = proc
        proc = null
        if (p != null) {
            runCatching { p.destroy() }
            runCatching { p.destroyForcibly() }
        }
        _state.update {
            it.copy(
                running = false,
                activeConns = 0,
                statusText = "متوقف شد",
            )
        }
    }
}
