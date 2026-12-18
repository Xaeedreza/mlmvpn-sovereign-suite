package com.mlmvpn.scanner.engines.cfbypass

import android.content.Context
import android.util.Log
import androidx.preference.PreferenceManager
import com.mlmvpn.scanner.data.CloudAuth
import com.mlmvpn.scanner.engines.sanction.AntiSanctionManager
import com.mlmvpn.scanner.models.CloudAccount
import com.mlmvpn.scanner.quick.MlmPoolClient
import com.mlmvpn.scanner.utils.VpnConfig
import com.mlmvpn.scanner.utils.XrayJsonGenerator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import java.util.UUID
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Zero-VPN Cloudflare Edge Pass («سپر کلودفلر بدون فیلترشکن») — Parseh v3.0.
 *
 * Three deterministic operating modes:
 * 1. AUTO_EDGE (default): Uses user's deployed Cloudflare Edge Worker over an automatically
 *    probed Clean Cloudflare Anycast IP + TLS ClientHello Fragmentation; if no personal Worker
 *    is configured, automatically falls back to a live TCP-verified edge node from the fast pool
 *    so geo-blocked AI/dev services (ChatGPT, Claude, Gemini, GitHub, Docker) open immediately.
 * 2. ZERO_WORKER_FRAGMENT: 100% server-free & account-free mode using Xray TLS ClientHello
 *    record/packet fragmentation + Anti-Sanction DoH (Shecan / 403.online / Electro / 1.1.1.1)
 *    + FakeDNS ECH-proof domain routing.
 * 3. WORKER_STRICT: Uses strictly the user's own Cloudflare Worker + Clean IP.
 *
 * Domestic banking, `.ir` sites, and non-selected apps/domains always bypass 100% direct.
 */
object CfEdgePassManager {

    private const val TAG = "CfEdgePassManager"
    const val NODE_ID = "__cf_edge_pass__"

    enum class BypassMode(val id: String, val titleFa: String, val descFa: String) {
        AUTO_EDGE(
            "auto_edge",
            "هوشمند (ورکر شخصی + استخر آزاد کلودفلر)",
            "رفع تحریم و فیلتر کامل حتی بدون اکانت کلودفلر؛ اولویت با ورکر شخصی و آی‌پی تمیز خودکار",
        ),
        ZERO_WORKER_FRAGMENT(
            "zero_worker",
            "بی‌سرور فوری (TLS Fragment + شکن/۴۰۳)",
            "بدون نیاز به هیچ سرور یا ورکر؛ تکه کردن هدر TLS + DNS ضدتحریم فقط برای دامنه‌های انتخابی",
        ),
        WORKER_STRICT(
            "worker_strict",
            "فقط ورکر اختصاصی من",
            "عبور انحصاری از ورکر کلودفلر حساب شخصی شما همراه با اسکنر خودکار IP تمیز",
        );

        companion object {
            fun byId(id: String?): BypassMode = entries.firstOrNull { it.id == id } ?: AUTO_EDGE
        }
    }

    private const val PREFS_MODE = "cf_bypass_mode_v2"
    private const val PREFS_DOMAINS = "cf_bypass_domains_v1"
    private const val PREFS_APPS = "cf_bypass_apps_v2"
    private const val PREFS_ACTIVE_PACKS = "cf_bypass_packs_v1"
    private const val PREFS_WORKER_URL = "cf_bypass_worker_url_v1"
    private const val PREFS_CLEAN_IP = "cf_bypass_clean_ip_v1"
    private const val PREFS_UUID = "cf_bypass_uuid_v1"

    val CANDIDATE_CLEAN_IPS = listOf(
        "104.16.132.229",
        "104.17.147.22",
        "172.64.80.1",
        "162.159.135.42",
        "188.114.96.3",
        "104.18.2.161",
        "172.67.73.39",
        "104.21.48.84",
        "162.159.192.1",
        "104.19.144.85",
    )

    val QUICK_APPS = listOf(
        "com.openai.chatgpt" to "ChatGPT",
        "com.anthropic.claude" to "Claude AI",
        "com.google.android.apps.bard" to "Google Gemini",
        "com.microsoft.copilot" to "Microsoft Copilot",
        "com.google.android.youtube" to "YouTube",
        "com.instagram.android" to "Instagram",
        "com.spotify.music" to "Spotify",
        "com.discord" to "Discord",
        "com.twitter.android" to "X (Twitter)",
        "org.telegram.messenger" to "Telegram",
    )

    data class DomainPack(
        val id: String,
        val titleFa: String,
        val domains: List<String>,
    )

    val PRESET_PACKS = listOf(
        DomainPack(
            id = "ai_suite",
            titleFa = "هوش مصنوعی (ChatGPT / Claude / Gemini)",
            domains = listOf(
                "chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com",
                "claude.ai", "anthropic.com", "gemini.google.com", "aistudio.google.com",
                "generativelanguage.googleapis.com", "perplexity.ai", "copilot.microsoft.com",
                "deepseek.com", "grok.com", "x.ai", "huggingface.co",
            ),
        ),
        DomainPack(
            id = "dev_cloud",
            titleFa = "توسعه و کلود (GitHub / Docker / npm / Google)",
            domains = listOf(
                "github.com", "api.github.com", "raw.githubusercontent.com", "ghcr.io",
                "registry.npmjs.org", "pypi.org", "hub.docker.com", "registry-1.docker.io",
                "android.googlesource.com", "dl.google.com", "maven.google.com",
                "developers.google.com", "firebase.google.com", "gitlab.com",
            ),
        ),
        DomainPack(
            id = "social_media",
            titleFa = "شبکه‌های اجتماعی و رسانه",
            domains = listOf(
                "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
                "x.com", "twitter.com", "twimg.com", "instagram.com", "cdninstagram.com",
                "reddit.com", "spotify.com", "soundcloud.com", "t.me", "telegram.org",
            ),
        ),
        DomainPack(
            id = "gaming_login",
            titleFa = "لاگین گیمینگ و استور",
            domains = listOf(
                "store.steampowered.com", "steamcommunity.com", "epicgames.com",
                "riotgames.com", "auth.riotgames.com", "discord.com", "gateway.discord.gg",
                "play.google.com", "supercell.com", "ea.com", "ubisoft.com",
            ),
        ),
    )

    private val client = OkHttpClient.Builder()
        .protocols(com.mlmvpn.scanner.engines.cloud.WorkerRoute.HTTP1)
        .socketFactory(com.mlmvpn.scanner.engines.cloud.WorkerRoute.cfSocketFactory())
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .writeTimeout(20, TimeUnit.SECONDS)
        .build()

    fun getMode(context: Context): BypassMode {
        val raw = PreferenceManager.getDefaultSharedPreferences(context).getString(PREFS_MODE, BypassMode.AUTO_EDGE.id)
        return BypassMode.byId(raw)
    }

    fun setMode(context: Context, mode: BypassMode) {
        PreferenceManager.getDefaultSharedPreferences(context).edit()
            .putString(PREFS_MODE, mode.id).apply()
    }

    fun getSelectedApps(context: Context): Set<String> {
        val raw = PreferenceManager.getDefaultSharedPreferences(context).getString(PREFS_APPS, "[]") ?: "[]"
        val out = linkedSetOf<String>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val pkg = arr.optString(i).trim()
                if (pkg.isNotEmpty()) out.add(pkg)
            }
        } catch (_: Exception) {}
        return out
    }

    fun toggleApp(context: Context, packageName: String, enabled: Boolean) {
        val set = getSelectedApps(context).toMutableSet()
        if (enabled) set.add(packageName) else set.remove(packageName)
        val arr = JSONArray()
        set.sorted().forEach { arr.put(it) }
        PreferenceManager.getDefaultSharedPreferences(context).edit()
            .putString(PREFS_APPS, arr.toString()).apply()
    }

    /** Effective packages routed when Per-App mode is active (includes Play Services companion if Gemini/Bard chosen). */
    fun routedPackages(context: Context): Set<String> {
        val chosen = getSelectedApps(context)
        if (chosen.isEmpty()) return emptySet()
        val out = LinkedHashSet<String>(chosen)
        if ("com.google.android.apps.bard" in chosen || "com.google.android.apps.gemini" in chosen) {
            out.add("com.google.android.gms")
        }
        return out
    }

    fun getEnabledPacks(context: Context): Set<String> {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        val raw = prefs.getString(PREFS_ACTIVE_PACKS, "[\"ai_suite\",\"dev_cloud\"]") ?: "[\"ai_suite\",\"dev_cloud\"]"
        val out = linkedSetOf<String>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) out.add(arr.getString(i))
        } catch (_: Exception) {
            out.add("ai_suite")
        }
        return out
    }

    fun togglePack(context: Context, packId: String, enabled: Boolean) {
        val set = getEnabledPacks(context).toMutableSet()
        if (enabled) set.add(packId) else set.remove(packId)
        val arr = JSONArray()
        set.forEach { arr.put(it) }
        PreferenceManager.getDefaultSharedPreferences(context).edit()
            .putString(PREFS_ACTIVE_PACKS, arr.toString()).apply()
    }

    fun getCustomDomains(context: Context): List<String> {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        val raw = prefs.getString(PREFS_DOMAINS, "[]") ?: "[]"
        val out = linkedSetOf<String>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val d = normalizeDomain(arr.getString(i))
                if (d != null) out.add(d)
            }
        } catch (_: Exception) {}
        return out.toList()
    }

    fun addCustomDomain(context: Context, raw: String): Boolean {
        val d = normalizeDomain(raw) ?: return false
        val current = getCustomDomains(context).toMutableSet()
        current.add(d)
        val arr = JSONArray()
        current.sorted().forEach { arr.put(it) }
        PreferenceManager.getDefaultSharedPreferences(context).edit()
            .putString(PREFS_DOMAINS, arr.toString()).apply()
        return true
    }

    fun removeCustomDomain(context: Context, domain: String) {
        val d = domain.trim().lowercase()
        val current = getCustomDomains(context).filterNot { it == d }
        val arr = JSONArray()
        current.forEach { arr.put(it) }
        PreferenceManager.getDefaultSharedPreferences(context).edit()
            .putString(PREFS_DOMAINS, arr.toString()).apply()
    }

    fun getAllEffectiveDomains(context: Context): List<String> {
        val packs = getEnabledPacks(context)
        val out = linkedSetOf<String>()
        PRESET_PACKS.filter { it.id in packs }.forEach { out.addAll(it.domains) }
        out.addAll(getCustomDomains(context))
        return out.sorted()
    }

    fun getWorkerUrl(context: Context): String =
        PreferenceManager.getDefaultSharedPreferences(context).getString(PREFS_WORKER_URL, "")?.trim().orEmpty()

    fun setWorkerUrl(context: Context, url: String) {
        PreferenceManager.getDefaultSharedPreferences(context).edit()
            .putString(PREFS_WORKER_URL, url.trim().removeSuffix("/")).apply()
    }

    fun getCleanIp(context: Context): String =
        PreferenceManager.getDefaultSharedPreferences(context).getString(PREFS_CLEAN_IP, "")?.trim().orEmpty()

    fun setCleanIp(context: Context, ip: String) {
        PreferenceManager.getDefaultSharedPreferences(context).edit()
            .putString(PREFS_CLEAN_IP, ip.trim()).apply()
    }

    fun getOrCreateUuid(context: Context): String {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        val existing = prefs.getString(PREFS_UUID, null)
        if (!existing.isNullOrBlank()) return existing
        val created = UUID.randomUUID().toString()
        prefs.edit().putString(PREFS_UUID, created).apply()
        return created
    }

    fun setUuid(context: Context, uuid: String) {
        val clean = uuid.trim()
        if (clean.isNotEmpty()) {
            PreferenceManager.getDefaultSharedPreferences(context).edit()
                .putString(PREFS_UUID, clean).apply()
        }
    }

    fun normalizeDomain(input: String): String? {
        var s = input.trim().lowercase()
        if (s.isEmpty()) return null
        s = s.removePrefix("https://").removePrefix("http://")
        s = s.substringBefore('/').substringBefore(':').removePrefix("*.")
        return s.takeIf { it.contains('.') && !it.contains(' ') && it.length <= 253 }
    }

    /**
     * Scans candidate Cloudflare Anycast IPs in parallel on TCP:443 and returns the lowest-latency
     * reachable Clean IP (or "104.16.132.229" fallback).
     */
    suspend fun scanBestCleanIp(timeoutMs: Int = 1600): Pair<String, Long> = withContext(Dispatchers.IO) {
        val measured = coroutineScope {
            CANDIDATE_CLEAN_IPS.map { ip ->
                async {
                    val t0 = System.currentTimeMillis()
                    try {
                        Socket().use { s ->
                            s.connect(InetSocketAddress(ip, 443), timeoutMs)
                        }
                        ip to (System.currentTimeMillis() - t0)
                    } catch (_: Exception) {
                        null
                    }
                }
            }.awaitAll().filterNotNull()
        }
        measured.minByOrNull { it.second } ?: ("104.16.132.229" to -1L)
    }

    /**
     * Builds the Zero-Worker Server-Free TLS-Fragment + Anti-Sanction DoH Xray config.
     */
    private fun buildZeroWorkerFragmentConfig(
        localPort: Int,
        routingDomains: List<String>,
        proxyEverything: Boolean,
    ): String {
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
                put("destOverride", JSONArray().put("fakedns").put("http").put("tls").put("quic"))
                put("routeOnly", false)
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
        // Fragmented freedom outbound for selected domains/apps
        outbounds.put(JSONObject().apply {
            put("tag", "proxy")
            put("protocol", "freedom")
            put("settings", JSONObject().apply {
                put("domainStrategy", "UseIPv4")
                put("fragment", JSONObject().apply {
                    put("packets", "tlshello")
                    put("length", "10-20")
                    put("interval", "5-10")
                })
            })
            put("streamSettings", JSONObject().apply {
                put("sockopt", JSONObject().apply {
                    put("tcpNoDelay", true)
                })
            })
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

        val dnsServers = JSONArray()
        if (routingDomains.isNotEmpty()) {
            dnsServers.put(JSONObject().apply {
                put("address", "https://free.shecan.ir/dns-query")
                put("domains", JSONArray().apply { routingDomains.forEach { put(it) } })
                put("tag", "sanction-dns-1")
            })
            dnsServers.put(JSONObject().apply {
                put("address", "https://dns.403.online/dns-query")
                put("domains", JSONArray().apply { routingDomains.forEach { put(it) } })
                put("tag", "sanction-dns-2")
            })
        }
        dnsServers.put(JSONObject().apply {
            put("address", "https://1.1.1.1/dns-query")
            put("tag", "remote-dns")
        })
        dnsServers.put("8.8.8.8")
        json.put("dns", JSONObject().put("servers", dnsServers))

        val rules = JSONArray()
        rules.put(JSONObject().apply {
            put("type", "field"); put("port", 53); put("outboundTag", "dns-out")
        })
        // Block UDP/443 QUIC on selected domains so browsers fall back to TCP TLS-fragmented handshake
        if (proxyEverything) {
            rules.put(JSONObject().apply {
                put("type", "field"); put("network", "udp"); put("port", 443); put("outboundTag", "block")
            })
            rules.put(JSONObject().apply {
                put("type", "field"); put("port", "0-65535"); put("outboundTag", "proxy")
            })
        } else if (routingDomains.isNotEmpty()) {
            rules.put(JSONObject().apply {
                put("type", "field")
                put("network", "udp")
                put("port", 443)
                put("domain", JSONArray().apply { routingDomains.forEach { put(it) } })
                put("outboundTag", "block")
            })
            rules.put(JSONObject().apply {
                put("type", "field")
                put("domain", JSONArray().apply { routingDomains.forEach { put(it) } })
                put("outboundTag", "proxy")
            })
        }
        // Domestic Iran ranges stay direct
        rules.put(JSONObject().apply {
            put("type", "field")
            put("domain", JSONArray().put("geosite:category-ir").put("regexp:.*\\.ir$"))
            put("outboundTag", "direct")
        })
        json.put("routing", JSONObject().apply {
            put("domainStrategy", "IPIfNonMatch")
            put("rules", rules)
        })
        return json.toString()
    }

    /**
     * Picks a live TCP-reachable VLESS/Trojan/VMess config from the fast pool when the user has
     * no personal Worker yet in AUTO_EDGE mode.
     */
    private suspend fun pickVerifiedPoolFallbackUri(context: Context): String? = withContext(Dispatchers.IO) {
        val pool = runCatching { MlmPoolClient.fetch(context) }.getOrDefault(emptyList())
        if (pool.isEmpty()) return@withContext null
        val candidates = pool.filter { it.protocol in setOf("vless", "trojan", "vmess") && it.port > 0 }.take(18)
        val alive = coroutineScope {
            candidates.map { node ->
                async {
                    val t0 = System.currentTimeMillis()
                    try {
                        Socket().use { s ->
                            s.connect(InetSocketAddress(node.host, node.port), 1800)
                        }
                        node.uri to (System.currentTimeMillis() - t0)
                    } catch (_: Exception) {
                        null
                    }
                }
            }.awaitAll().filterNotNull()
        }
        alive.minByOrNull { it.second }?.first
    }

    /**
     * Build a split-tunnel Xray configuration for selected domains and/or apps.
     */
    suspend fun buildSplitTunnelConfig(context: Context, localPort: Int): String? = withContext(Dispatchers.IO) {
        val mode = getMode(context)
        val routingDomains = getAllEffectiveDomains(context).map { "domain:$it" }
        val apps = routedPackages(context)
        if (routingDomains.isEmpty() && apps.isEmpty()) return@withContext null

        if (mode == BypassMode.ZERO_WORKER_FRAGMENT) {
            return@withContext buildZeroWorkerFragmentConfig(
                localPort = localPort,
                routingDomains = routingDomains,
                proxyEverything = apps.isNotEmpty(),
            )
        }

        val workerUrl = getWorkerUrl(context)
        val uuid = getOrCreateUuid(context)
        var cleanIp = getCleanIp(context)

        val vlessUri: String? = when {
            workerUrl.isNotBlank() -> {
                if (cleanIp.isBlank()) {
                    cleanIp = scanBestCleanIp().first
                    setCleanIp(context, cleanIp)
                }
                val host = workerUrl.removePrefix("https://").removePrefix("http://").substringBefore('/')
                val path = "/?ed=2560"
                "vless://$uuid@$cleanIp:443?encryption=none&security=tls&sni=$host&fp=chrome&type=ws&host=$host&path=$path#Parseh-CF-Edge"
            }
            mode == BypassMode.WORKER_STRICT -> AntiSanctionManager.getExitVless(context)
            else -> {
                // AUTO_EDGE: check CloudManager's existing worker first, then live fast-pool fallback,
                // and finally Zero-Worker TLS Fragment if completely offline.
                AntiSanctionManager.getExitVless(context)
                    ?: pickVerifiedPoolFallbackUri(context)
                    ?: return@withContext buildZeroWorkerFragmentConfig(
                        localPort = localPort,
                        routingDomains = routingDomains,
                        proxyEverything = apps.isNotEmpty(),
                    )
            }
        }

        val parsed = vlessUri?.let { VpnConfig.parseUri(it) }
            ?: if (mode == BypassMode.AUTO_EDGE) {
                return@withContext buildZeroWorkerFragmentConfig(
                    localPort = localPort,
                    routingDomains = routingDomains,
                    proxyEverything = apps.isNotEmpty(),
                )
            } else return@withContext null

        XrayJsonGenerator.generateAntiSanctionConfig(
            config = parsed,
            localPort = localPort,
            sanctionedDomains = routingDomains,
            backendDns = "1.1.1.1",
            proxyEverything = apps.isNotEmpty(),
        )
    }

    /**
     * Deploy `assets/cf_edge_pass_worker.js` directly onto the user's Cloudflare account.
     */
    suspend fun deployEdgePassWorker(
        context: Context,
        account: CloudAccount,
        workerName: String = "parseh-edge-pass",
        proxyIp: String = "",
    ): Pair<Boolean, String> = withContext(Dispatchers.IO) {
        try {
            val scriptSrc = context.assets.open("cf_edge_pass_worker.js").bufferedReader().use { it.readText() }
            val uuid = getOrCreateUuid(context)

            val bindings = JSONArray().apply {
                put(JSONObject().apply {
                    put("name", "UUID")
                    put("type", "plain_text")
                    put("text", uuid)
                })
                if (proxyIp.isNotBlank()) {
                    put(JSONObject().apply {
                        put("name", "PROXYIP")
                        put("type", "plain_text")
                        put("text", proxyIp.trim())
                    })
                }
            }
            val metadata = JSONObject().apply {
                put("main_module", "worker.js")
                put("compatibility_date", "2024-11-01")
                put("bindings", bindings)
            }

            val body = MultipartBody.Builder()
                .setType(MultipartBody.FORM)
                .addFormDataPart(
                    "metadata",
                    null,
                    metadata.toString().toRequestBody("application/json".toMediaType()),
                )
                .addFormDataPart(
                    "worker.js",
                    "worker.js",
                    scriptSrc.toRequestBody("application/javascript+module".toMediaType()),
                )
                .build()

            val headers = CloudAuth.headers(account)
            val putReq = Request.Builder()
                .url("https://api.cloudflare.com/client/v4/accounts/${account.accountId}/workers/scripts/$workerName")
                .apply {
                    for (i in 0 until headers.size) {
                        val name = headers.name(i)
                        if (!name.equals("Content-Type", ignoreCase = true)) {
                            addHeader(name, headers.value(i))
                        }
                    }
                }
                .put(body)
                .build()

            client.newCall(putReq).execute().use { resp ->
                val txt = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) {
                    return@withContext false to "CF API ${resp.code}: ${txt.take(220)}"
                }
            }

            val enableBody = """{"enabled":true}""".toRequestBody("application/json".toMediaType())
            val subEnableReq = Request.Builder()
                .url("https://api.cloudflare.com/client/v4/accounts/${account.accountId}/workers/scripts/$workerName/subdomain")
                .headers(headers)
                .post(enableBody)
                .build()
            client.newCall(subEnableReq).execute().close()

            var subPrefix = account.name.lowercase().replace(Regex("[^a-z0-9-]"), "")
            val subReq = Request.Builder()
                .url("https://api.cloudflare.com/client/v4/accounts/${account.accountId}/workers/subdomain")
                .headers(headers)
                .get()
                .build()
            client.newCall(subReq).execute().use { r ->
                if (r.isSuccessful) {
                    val obj = JSONObject(r.body?.string().orEmpty())
                    val s = obj.optJSONObject("result")?.optString("subdomain")
                    if (!s.isNullOrBlank()) subPrefix = s
                }
            }

            val finalUrl = "https://$workerName.$subPrefix.workers.dev"
            setWorkerUrl(context, finalUrl)
            if (getCleanIp(context).isBlank()) {
                val (bestIp, _) = scanBestCleanIp()
                setCleanIp(context, bestIp)
            }
            true to finalUrl
        } catch (e: Exception) {
            Log.e(TAG, "deployEdgePassWorker error", e)
            false to (e.message ?: "Deploy error")
        }
    }

    data class ProbeResult(
        val domain: String,
        val directStatus: String,
        val directMs: Long,
        val edgeStatus: String,
        val edgeMs: Long,
    )

    suspend fun probeDomain(context: Context, rawDomain: String): ProbeResult = withContext(Dispatchers.IO) {
        val domain = normalizeDomain(rawDomain) ?: rawDomain.trim()
        val t0 = System.currentTimeMillis()
        val directStatus = try {
            val s = Socket()
            s.connect(InetSocketAddress(domain, 443), 4000)
            s.soTimeout = 4000
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = factory.createSocket(s, domain, 443, true) as SSLSocket
            try {
                val p = ssl.sslParameters
                p.serverNames = listOf(SNIHostName(domain))
                ssl.sslParameters = p
            } catch (_: Exception) {}
            ssl.startHandshake()
            ssl.outputStream.write("HEAD / HTTP/1.1\r\nHost: $domain\r\nConnection: close\r\n\r\n".toByteArray())
            val firstLine = ssl.inputStream.bufferedReader().readLine() ?: "closed"
            ssl.close()
            firstLine.take(36)
        } catch (e: Exception) {
            "مسدود/خطا: ${e.javaClass.simpleName}"
        }
        val directMs = System.currentTimeMillis() - t0

        val workerUrl = getWorkerUrl(context)
        val t1 = System.currentTimeMillis()
        val edgeStatus = if (workerUrl.isBlank()) {
            val (ip, ms) = scanBestCleanIp(1500)
            if (ms >= 0) "لبهٔ کلودفلر آماده ($ip)" else "حالت بدون ورکر آماده"
        } else {
            try {
                val req = Request.Builder().url("$workerUrl/_edge/https://$domain/").get().build()
                client.newCall(req).execute().use { r -> "HTTP ${r.code}" }
            } catch (e: Exception) {
                "خطا: ${e.javaClass.simpleName}"
            }
        }
        val edgeMs = System.currentTimeMillis() - t1

        ProbeResult(domain, directStatus, directMs, edgeStatus, edgeMs)
    }
}
