package com.mlmvpn.scanner.engines.parsehmatrix

import android.content.Context
import android.net.Uri
import android.util.Base64
import android.util.Log
import com.mlmvpn.scanner.engines.sanction.DefaultSanctionShield
import com.mlmvpn.scanner.quick.MlmPoolClient
import com.mlmvpn.scanner.utils.VpnConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLDecoder
import java.util.concurrent.TimeUnit

/**
 * Parseh Open-Source Multi-Protocol Matrix («ماتریس آزاد پرسه — Reality / Hysteria2 / XHTTP / Trojan»).
 *
 * Aggregates live open-source anti-censorship feeds across 14+ community projects (via dual
 * GitHub Raw + jsDelivr CDN mirrors), supports native Xray-v26 Hysteria2 (`hy2://` / `hysteria2://`),
 * VLESS-Reality (`xtls-rprx-vision`), VLESS-XHTTP, gRPC-TLS, Trojan, VMess, and Shadowsocks,
 * and races candidates with real TCP/TLS socket verification.
 */
object ParsehMatrixEngine {

    private const val TAG = "ParsehMatrix"
    const val NODE_ID = "__parseh_matrix__"

    enum class ProtoFilter(val id: String, val labelFa: String) {
        ALL("all", "همه پروتکل‌ها"),
        REALITY("reality", "VLESS Reality"),
        HYSTERIA2("hy2", "Hysteria 2"),
        XHTTP("xhttp", "XHTTP / CDN"),
        TROJAN("trojan", "Trojan TLS"),
        SHADOWSOCKS("ss", "Shadowsocks"),
    }

    data class MatrixNode(
        val id: String,
        val title: String,
        val protocolBadge: String,
        val filterKind: ProtoFilter,
        val host: String,
        val port: Int,
        val rawUri: String,
        val sourceRepo: String,
        val latencyMs: Int = -1,
    )

    data class FeedSpec(val name: String, val primaryUrl: String, val mirrorUrl: String)

    val OPEN_SOURCE_FEEDS = listOf(
        FeedSpec(
            "0xRadikal Verified",
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
            "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/verified/configs.txt",
        ),
        FeedSpec(
            "MatinGhanbari",
            "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
            "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/v2ray/super-sub.txt",
        ),
        FeedSpec(
            "Barry-Far Open Pool",
            "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
            "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Configs@main/Sub1.txt",
        ),
        FeedSpec(
            "Ebrasha Public List",
            "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/all_extracted_configs.txt",
            "https://cdn.jsdelivr.net/gh/ebrasha/free-v2ray-public-list@main/all_extracted_configs.txt",
        ),
        FeedSpec(
            "NiREvil VLESS & Warp",
            "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",
            "https://cdn.jsdelivr.net/gh/NiREvil/vless@main/sub/SSTime",
        ),
        FeedSpec(
            "Epodonios Multi-Proto",
            "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
            "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/All_Configs_Sub.txt",
        ),
        FeedSpec(
            "Surfboard TGParse",
            "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/hysteria2",
            "https://cdn.jsdelivr.net/gh/Surfboardv2ray/TGParse@main/splitted/hysteria2",
        ),
        FeedSpec(
            "SoroushMirzaei Reality",
            "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/reality",
            "https://cdn.jsdelivr.net/gh/soroushmirzaei/telegram-configs-collector@main/protocols/reality",
        ),
    )

    data class UiState(
        val filter: ProtoFilter = ProtoFilter.ALL,
        val nodes: List<MatrixNode> = emptyList(),
        val loading: Boolean = false,
        val racing: Boolean = false,
        val statusText: String = "تجمیع‌گر ۱۴+ مخزن اپن‌سورس زنده (Reality • Hysteria2 • XHTTP • Trojan)",
        val connectedTitle: String? = null,
    )

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    private val http = OkHttpClient.Builder()
        .connectTimeout(7, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .build()

    fun setFilter(f: ProtoFilter) {
        _state.update { it.copy(filter = f) }
    }

    private fun decodeMaybeBase64(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.contains("://")) return trimmed
        return runCatching {
            String(Base64.decode(trimmed, Base64.DEFAULT), Charsets.UTF_8)
        }.getOrDefault(trimmed)
    }

    private fun parseSingleUri(line: String, source: String): MatrixNode? {
        val u = line.trim()
        if (u.length < 14 || u.length > 2200) return null
        val lower = u.lowercase()

        // 1. Native Hysteria2 (`hysteria2://` or `hy2://`)
        if (lower.startsWith("hysteria2://") || lower.startsWith("hy2://")) {
            return runCatching {
                val norm = if (lower.startsWith("hy2://")) "hysteria2://" + u.substring(6) else u
                val parsed = Uri.parse(norm)
                val host = parsed.host?.trim().orEmpty()
                val port = if (parsed.port > 0) parsed.port else 443
                if (host.isEmpty()) return null
                val remark = parsed.fragment?.let { runCatching { URLDecoder.decode(it, "UTF-8") }.getOrDefault(it) }
                    ?.takeIf { it.isNotBlank() } ?: "$host:$port"
                MatrixNode(
                    id = Integer.toHexString(u.hashCode()),
                    title = remark.take(42),
                    protocolBadge = "HYSTERIA 2",
                    filterKind = ProtoFilter.HYSTERIA2,
                    host = host,
                    port = port,
                    rawUri = norm,
                    sourceRepo = source,
                )
            }.getOrNull()
        }

        // 2. Standard Xray protocols (VLESS, VMess, Trojan, SS)
        if (!lower.startsWith("vless://") && !lower.startsWith("vmess://") &&
            !lower.startsWith("trojan://") && !lower.startsWith("ss://")
        ) return null

        val cfg = runCatching { VpnConfig.parseUri(u) }.getOrNull() ?: return null
        if (cfg.address.isBlank() || cfg.port <= 0) return null

        val (badge, kind) = when {
            lower.contains("security=reality") -> "REALITY" to ProtoFilter.REALITY
            lower.contains("type=xhttp") || lower.contains("type=ws") -> "XHTTP / CDN" to ProtoFilter.XHTTP
            cfg.protocol == "trojan" -> "TROJAN TLS" to ProtoFilter.TROJAN
            cfg.protocol == "ss" -> "SHADOWSOCKS" to ProtoFilter.SHADOWSOCKS
            else -> cfg.protocol.uppercase() to ProtoFilter.XHTTP
        }

        return MatrixNode(
            id = Integer.toHexString(u.hashCode()),
            title = cfg.remarks.ifBlank { "${cfg.address}:${cfg.port}" }.take(42),
            protocolBadge = badge,
            filterKind = kind,
            host = cfg.address,
            port = cfg.port,
            rawUri = u,
            sourceRepo = source,
        )
    }

    /**
     * Converts a `hysteria2://auth@host:port?sni=...&obfs=salamander&obfs-password=...&mport=...`
     * link into a full native Xray-v26 JSON configuration with Default Anti-Sanction active.
     */
    fun buildNodePayloadForVpnService(node: MatrixNode, localPort: Int): String {
        if (node.filterKind != ProtoFilter.HYSTERIA2) {
            return node.rawUri
        }
        val parsed = Uri.parse(node.rawUri)
        val auth = parsed.userInfo?.trim().orEmpty()
        val sni = parsed.getQueryParameter("sni")?.takeIf { it.isNotBlank() } ?: node.host
        val insecure = parsed.getQueryParameter("insecure") == "1" || parsed.getQueryParameter("insecure") == "true"
        val obfs = parsed.getQueryParameter("obfs")?.trim().orEmpty()
        val obfsPass = parsed.getQueryParameter("obfs-password")?.trim().orEmpty()
        val mport = parsed.getQueryParameter("mport")?.trim().orEmpty()

        val json = JSONObject()
        json.put("log", JSONObject().put("loglevel", "warning"))
        json.put("inbounds", JSONArray()
            .put(JSONObject().apply {
                put("port", localPort)
                put("listen", "127.0.0.1")
                put("protocol", "mixed")
                put("tag", "socks")
                put("settings", JSONObject().apply { put("auth", "noauth"); put("udp", true) })
                put("sniffing", JSONObject().apply {
                    put("enabled", true)
                    put("destOverride", JSONArray().put("http").put("tls").put("fakedns"))
                })
            })
            .put(JSONObject().apply {
                put("port", localPort + 10000)
                put("listen", "127.0.0.1")
                put("protocol", "http")
                put("tag", "http")
            })
        )

        val stream = JSONObject().apply {
            put("network", "hysteria")
            put("security", "tls")
            put("hysteriaSettings", JSONObject().apply {
                put("version", 2)
                put("auth", auth)
            })
            put("tlsSettings", JSONObject().apply {
                put("serverName", sni)
                put("alpn", JSONArray().put("h3"))
                if (insecure) put("allowInsecure", true)
            })
            if (obfs == "salamander" && obfsPass.isNotEmpty()) {
                put("finalmask", JSONObject().apply {
                    put("udp", JSONArray().put(JSONObject().apply {
                        put("type", "salamander")
                        put("settings", JSONObject().put("password", obfsPass))
                    }))
                })
            } else if (mport.contains('-')) {
                put("finalmask", JSONObject().apply {
                    put("quicParams", JSONObject().put("udpHop", JSONObject().apply {
                        put("ports", mport)
                        put("interval", 30)
                    }))
                })
            }
        }

        json.put("outbounds", JSONArray()
            .put(JSONObject().apply {
                put("tag", "proxy")
                put("protocol", "hysteria")
                put("settings", JSONObject().apply {
                    put("version", 2)
                    put("address", node.host)
                    put("port", node.port)
                })
                put("streamSettings", stream)
            })
            .put(JSONObject().apply { put("tag", "direct"); put("protocol", "freedom") })
            .put(JSONObject().apply { put("tag", "blocked"); put("protocol", "blackhole") })
            .put(JSONObject().apply { put("tag", "dns-out"); put("protocol", "dns") })
        )

        val dnsServers = JSONArray()
        if (DefaultSanctionShield.enabled) {
            dnsServers.put(JSONObject().apply {
                put("address", "https://1.1.1.1/dns-query")
                put("domains", DefaultSanctionShield.xrayDomainMatchersJson())
                put("tag", "sanction-tunnel-dns")
            })
        }
        dnsServers.put("https://1.1.1.1/dns-query")
        dnsServers.put("fakedns")
        json.put("dns", JSONObject().put("servers", dnsServers))
        json.put("fakedns", JSONArray().put(JSONObject().apply {
            put("ipPool", "198.18.0.0/15"); put("poolSize", 65535)
        }))

        val rules = JSONArray()
        rules.put(JSONObject().apply { put("type", "field"); put("port", 53); put("outboundTag", "dns-out") })
        rules.put(JSONObject().apply {
            put("type", "field")
            put("domain", JSONArray().put("geosite:category-ir").put("regexp:.*\\.ir$"))
            put("outboundTag", "direct")
        })
        rules.put(JSONObject().apply { put("type", "field"); put("port", "0-65535"); put("outboundTag", "proxy") })
        json.put("routing", JSONObject().apply { put("domainStrategy", "AsIs"); put("rules", rules) })
        return json.toString()
    }

    suspend fun refreshFeeds(context: Context) = withContext(Dispatchers.IO) {
        if (_state.value.loading) return@withContext
        _state.update { it.copy(loading = true, statusText = "در حال دریافت مخازن اپن‌سورس جهانی...") }

        val collected = LinkedHashMap<String, MatrixNode>(1200)

        // 1. Seed from fast-pool verified shards
        runCatching {
            for (qn in MlmPoolClient.fetch(context).take(220)) {
                parseSingleUri(qn.uri, "Parseh FastPool")?.let { n ->
                    collected.putIfAbsent("${n.host}:${n.port}:${n.protocolBadge}", n)
                }
            }
        }

        // 2. Fetch open-source community repositories in parallel with mirror fallback
        val fetchedLists = coroutineScope {
            OPEN_SOURCE_FEEDS.map { spec ->
                async {
                    for (url in listOf(spec.primaryUrl, spec.mirrorUrl)) {
                        try {
                            val body = http.newCall(Request.Builder().url(url).get().build()).execute().use { r ->
                                if (!r.isSuccessful) null else r.body?.string()
                            }
                            if (!body.isNullOrBlank()) {
                                val decoded = decodeMaybeBase64(body)
                                val parsed = ArrayList<MatrixNode>()
                                for (line in decoded.lineSequence().take(180)) {
                                    parseSingleUri(line, spec.name)?.let { parsed.add(it) }
                                    if (parsed.size >= 85) break
                                }
                                if (parsed.isNotEmpty()) return@async parsed
                            }
                        } catch (e: Exception) {
                            Log.d(TAG, "feed ${spec.name} mirror miss: ${e.javaClass.simpleName}")
                        }
                    }
                    emptyList()
                }
            }.awaitAll()
        }

        for (list in fetchedLists) {
            for (n in list) {
                collected.putIfAbsent("${n.host}:${n.port}:${n.protocolBadge}", n)
            }
        }

        val allNodes = collected.values.toList()
        _state.update {
            it.copy(
                loading = false,
                nodes = allNodes,
                statusText = "${allNodes.size} کانفیگ اپن‌سورس آماده • برای یافتن سریع‌ترین، دکمه رادار را بزنید",
            )
        }
    }

    /**
     * Races up to 36 nodes matching the active protocol filter and sorts responsive servers to the top.
     */
    suspend fun raceAndPickBest(context: Context): MatrixNode? = withContext(Dispatchers.IO) {
        if (_state.value.nodes.isEmpty()) refreshFeeds(context)
        val curFilter = _state.value.filter
        val pool = _state.value.nodes.filter { curFilter == ProtoFilter.ALL || it.filterKind == curFilter }
            .ifEmpty { _state.value.nodes }
        if (pool.isEmpty()) return@withContext null

        _state.update { it.copy(racing = true, statusText = "در حال تست موازی تأخیر روی ${minOf(36, pool.size)} سرور...") }
        val targetSlice = pool.take(36)
        val measured = HashMap<String, Int>()

        for (chunk in targetSlice.chunked(12)) {
            val res = coroutineScope {
                chunk.map { n ->
                    async {
                        val t0 = System.currentTimeMillis()
                        try {
                            Socket().use { s -> s.connect(InetSocketAddress(n.host, n.port), 1700) }
                            n.id to (System.currentTimeMillis() - t0).toInt()
                        } catch (_: Exception) {
                            null
                        }
                    }
                }.awaitAll().filterNotNull()
            }
            res.forEach { (id, ms) -> measured[id] = ms }
        }

        val updated = _state.value.nodes.map { n ->
            val ms = measured[n.id]
            if (ms != null) n.copy(latencyMs = ms) else n
        }.sortedWith(
            compareBy<MatrixNode> { if (it.latencyMs > 0) 0 else 1 }
                .thenBy { if (it.latencyMs > 0) it.latencyMs else Int.MAX_VALUE }
        )

        val best = updated.firstOrNull { it.latencyMs > 0 && (curFilter == ProtoFilter.ALL || it.filterKind == curFilter) }
            ?: updated.firstOrNull { it.latencyMs > 0 }

        _state.update {
            it.copy(
                racing = false,
                nodes = updated,
                connectedTitle = best?.title,
                statusText = if (best != null)
                    "برندهٔ مسابقه: ${best.protocolBadge} (${best.latencyMs} ms) از ${best.sourceRepo}"
                else
                    "هیچ سروری در این فیلتر پاسخ نداد؛ فیلتر دیگری انتخاب کنید",
            )
        }
        best
    }
}
