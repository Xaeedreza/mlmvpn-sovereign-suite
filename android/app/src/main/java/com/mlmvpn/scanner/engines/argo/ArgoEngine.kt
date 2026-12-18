package com.mlmvpn.scanner.engines.argo

import android.content.Context
import android.util.Base64
import android.util.Log
import androidx.preference.PreferenceManager
import com.mlmvpn.scanner.engines.cfbypass.CfEdgePassManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPOutputStream
import java.util.zip.InflaterInputStream
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * ArgoVPN Protocol Engine («آرگو VPN — پل‌ها، فالکن‌ها و سرورهای عمومی») for Parseh Android.
 *
 * Implements authentic Argo Authenticator v3 (RSA-OAEP-SHA256 + gzip header -> HKDF-SHA256
 * AES-256-GCM response with HMAC-SHA256 AAD), signed Bridge Block decoding, custom Falcon
 * domain support, automatic Cloudflare Clean-IP routing, and VMess+WS/gRPC execution on Xray.
 */
object ArgoEngine {

    private const val TAG = "ArgoEngine"
    const val NODE_ID = "__parseh_argo__"

    private const val BRIDGE_KEY_SPKI =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwVEhfRU709R1WPT3cVgu2beUJGJ7OHk27uQjfc6PxpLdg+GKqm/t8c2GMH6FCgcRsB+s8FH+YD8gXiiE5b4g/Q=="
    private const val RSA_SPKI =
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAz/M4JOwjHadx2ZsZZOATv0sT+YCtleYy4BPBBYA1KKypT59gVc5y1geVIbV6ssktTGnWE7q2BQsKG6QLZ13Xzdc/uYHm8hcQewlsUrh5i3qs9kyZSHXV9TqPna4sKX9pVxMxO+PfUWABzygRgDdpP3x/Y8my7oh3NVbRKrWrabcAtuyL3mdQGCWHooaVQfYttLWBuCSDUF8C5AnDUNQ5DnOrQFt8bKMQoqt7aj97Ecf2TiU0jxUAKt5QpmuS+Yjrny6/U7aCFU9iP+uQFwKNBRpxwlR/OS4mIq9gCWkrI7FWJ2i4AGU878IwiwGKYwvJK2Pyk3+6fW4dVg7+K+6B7QIDAQAB"

    private const val PREF_USER_ENDPOINTS = "parseh_argo_user_eps_v1"

    data class ArgoEndpoint(
        val kind: String, // "b" = Bridge, "p" = Public, "f" = Falcon, "u" = User
        val host: String,
        val port: Int = 443,
        val protocol: String = "A", // "A" = WS, "B" = gRPC
        val country: String = "DE",
        val source: String = "",
        val exitIp: String = "",
        val latencyMs: Int = -1,
    ) {
        val kindLabelFa: String
            get() = when (kind) {
                "b" -> "پل آرگو"
                "f" -> "فالکن"
                "u" -> "پل/فالکن شخصی"
                else -> "سرور عمومی"
            }
    }

    data class AuthInfo(
        val uuid: String,
        val token: String,
        val wsPath: String,
        val grpcServiceName: String,
        val latencyMs: Int,
    )

    data class UiState(
        val endpoints: List<ArgoEndpoint> = emptyList(),
        val cleanIp: String = "",
        val statusMessage: String = "آماده احراز هویت و اتصال به شبکه آرگو",
        val testing: Boolean = false,
        val connectingHost: String? = null,
    )

    private val rng = SecureRandom()
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    private val rsaDer: ByteArray by lazy { Base64.decode(RSA_SPKI, Base64.DEFAULT) }
    private val macKey: ByteArray by lazy { hkdfExpand("HmacSHA256", rsaDer, "Argo-RSA-MAC-Key".toByteArray(), 32) }

    private fun b64NoPad(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.NO_WRAP).trimEnd('=')

    private fun hkdfExtract(alg: String, salt: ByteArray, ikm: ByteArray): ByteArray {
        val mac = Mac.getInstance(alg)
        mac.init(SecretKeySpec(salt, alg))
        return mac.doFinal(ikm)
    }

    private fun hkdfExpand(alg: String, prk: ByteArray, info: ByteArray, len: Int): ByteArray {
        val out = ByteArrayOutputStream(len + 64)
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < len) {
            val mac = Mac.getInstance(alg)
            mac.init(SecretKeySpec(prk, alg))
            mac.update(t)
            mac.update(info)
            mac.update(byteArrayOf(counter.toByte()))
            t = mac.doFinal()
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOf(len)
    }

    private fun sealRequest(jsonObj: JSONObject): String {
        val plain = jsonObj.toString().toByteArray(Charsets.UTF_8)
        val pubKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(rsaDer))
        val cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        val oaepParams = OAEPParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA256,
            PSource.PSpecified.DEFAULT,
        )
        cipher.init(Cipher.ENCRYPT_MODE, pubKey, oaepParams)
        val encrypted = cipher.doFinal(plain)
        val pad = ByteArray(1 + rng.nextInt(32)).also { rng.nextBytes(it) }

        val bos = ByteArrayOutputStream()
        GZIPOutputStream(bos).use { gz ->
            gz.write(encrypted)
            gz.write(pad)
        }
        return b64NoPad(bos.toByteArray())
    }

    /**
     * Decodes a pasted `-----BEGIN ARGO VPN BRIDGE BLOCK----- ...` or bare Falcon hostname.
     */
    fun parseUserBridgeOrFalcon(input: String): ArgoEndpoint? {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) return null

        // Check if it looks like a Bridge Block or zlib base64 envelope (`eJ...`)
        val markerRegex = Regex("""(?:-+|\+)+\s*(?:BEGIN|END)\s+ARGO\s+VPN\s+BRIDGE\s+BLOCK\s*(?:-+|\+)+""", RegexOption.IGNORE_CASE)
        if (markerRegex.containsMatchIn(trimmed) || trimmed.replace("\\s+".toRegex(), "").startsWith("eJ")) {
            val b64 = trimmed.replace(markerRegex, "").replace("\\s+".toRegex(), "")
            return runCatching {
                val compressed = Base64.decode(b64, Base64.DEFAULT)
                val inflated = InflaterInputStream(ByteArrayInputStream(compressed)).bufferedReader().use { it.readText() }
                val env = JSONObject(inflated)
                val payloadB64 = env.getString("payload")
                // Optional ECDSA P-256 signature verification
                runCatching {
                    val ecPub = KeyFactory.getInstance("EC")
                        .generatePublic(X509EncodedKeySpec(Base64.decode(BRIDGE_KEY_SPKI, Base64.DEFAULT)))
                    val sig = Signature.getInstance("SHA256withECDSA")
                    sig.initVerify(ecPub)
                    sig.update(payloadB64.toByteArray(Charsets.UTF_8))
                    sig.verify(Base64.decode(env.optString("signature"), Base64.DEFAULT))
                }
                val p = JSONObject(String(Base64.decode(payloadB64, Base64.DEFAULT), Charsets.UTF_8))
                val host = p.optString("server", p.optString("hostName")).trim().lowercase()
                if (!host.contains('.')) return null
                ArgoEndpoint(
                    kind = "u",
                    host = host,
                    port = p.optInt("port", 443),
                    protocol = if (p.optString("protocol", "A").equals("B", true)) "B" else "A",
                    country = "DE",
                    source = "user-bridge",
                )
            }.getOrNull()
        }

        // Otherwise treat as Falcon domain
        val host = trimmed.removePrefix("https://").removePrefix("http://").substringBefore('/').substringBefore(':').lowercase()
        if (host.length in 4..253 && host.contains('.') && !host.matches(Regex("""^\d+\.\d+\.\d+\.\d+$"""))) {
            return ArgoEndpoint(kind = "u", host = host, port = 443, protocol = "A", country = "DE", source = "user-falcon")
        }
        return null
    }

    fun loadEndpoints(context: Context): List<ArgoEndpoint> {
        val out = ArrayList<ArgoEndpoint>(180)
        // 1. User-added bridges/falcons first
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        runCatching {
            val arr = JSONArray(prefs.getString(PREF_USER_ENDPOINTS, "[]") ?: "[]")
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                out.add(
                    ArgoEndpoint(
                        kind = "u",
                        host = o.getString("host"),
                        port = o.optInt("port", 443),
                        protocol = o.optString("protocol", "A"),
                        country = o.optString("country", "DE"),
                        source = "شخصی",
                    )
                )
            }
        }
        // 2. Bundled argo/argo-pool.json
        runCatching {
            val raw = context.assets.open("argo/argo-pool.json").bufferedReader().use { it.readText() }
            val items = JSONObject(raw).optJSONArray("items")
            if (items != null) {
                for (i in 0 until items.length()) {
                    val row = items.optJSONArray(i) ?: continue
                    val kind = row.optString(0, "b")
                    val host = row.optString(1, "").trim().lowercase()
                    if (host.isEmpty() || out.any { it.host == host }) continue
                    val src = row.optString(4, "")
                    val cc = row.optString(7, "DE").takeIf { it.length == 2 && it != "0" } ?: "DE"
                    val exitIp = row.optString(9, "").takeIf { it != "0" } ?: ""
                    out.add(
                        ArgoEndpoint(
                            kind = kind,
                            host = host,
                            port = 443,
                            protocol = "A",
                            country = cc,
                            source = src,
                            exitIp = exitIp,
                        )
                    )
                }
            }
        }.onFailure { Log.w(TAG, "argo-pool load failed: ${it.message}") }

        _state.update { it.copy(endpoints = out) }
        return out
    }

    fun addUserEndpoint(context: Context, input: String): ArgoEndpoint? {
        val ep = parseUserBridgeOrFalcon(input) ?: return null
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        val arr = runCatching { JSONArray(prefs.getString(PREF_USER_ENDPOINTS, "[]") ?: "[]") }.getOrDefault(JSONArray())
        val next = JSONArray()
        next.put(JSONObject().apply {
            put("host", ep.host)
            put("port", ep.port)
            put("protocol", ep.protocol)
            put("country", ep.country)
        })
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            if (!o.optString("host").equals(ep.host, true)) next.put(o)
        }
        prefs.edit().putString(PREF_USER_ENDPOINTS, next.toString()).apply()
        loadEndpoints(context)
        return ep
    }

    /**
     * Executes Argo Authenticator v3 against [ep] via [cleanIp] (SNI = Host = ep.host).
     */
    suspend fun authenticate(ep: ArgoEndpoint, cleanIp: String, timeoutMs: Long = 8000L): AuthInfo? = withContext(Dispatchers.IO) {
        val t0 = System.currentTimeMillis()
        try {
            val salt = ByteArray(32).also { rng.nextBytes(it) }
            val seedA = ByteArray(32).also { rng.nextBytes(it) }
            val seedB = ByteArray(32).also { rng.nextBytes(it) }
            val secret = hkdfExpand(
                "HmacSHA512",
                hkdfExtract("HmacSHA512", seedA, seedB),
                "ArgoVPN-Derivation".toByteArray(),
                32,
            )
            val prk = hkdfExtract("HmacSHA256", salt, secret)
            val aesKey = hkdfExpand("HmacSHA256", prk, "Argo-AES-Key".toByteArray(), 32)
            val aesIv = hkdfExpand("HmacSHA256", prk, "Argo-AES-IV".toByteArray(), 12)

            val reqJson = JSONObject().apply {
                put("protocol", if (ep.protocol == "B") "B" else "A")
                put("request", "auth")
                put("salt", b64NoPad(salt))
                put("secret", b64NoPad(secret))
                put("t", System.currentTimeMillis())
                put("version", 3)
            }
            val authHeader = sealRequest(reqJson)
            val aadMac = Mac.getInstance("HmacSHA256")
            aadMac.init(SecretKeySpec(macKey, "HmacSHA256"))
            val aad = aadMac.doFinal(authHeader.toByteArray(Charsets.UTF_8))

            val pinnedDns = object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    if (cleanIp.isNotBlank() && hostname.equals(ep.host, ignoreCase = true)) {
                        return listOf(InetAddress.getByName(cleanIp))
                    }
                    return Dns.SYSTEM.lookup(hostname)
                }
            }

            val http = OkHttpClient.Builder()
                .dns(pinnedDns)
                .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .followRedirects(false)
                .build()

            val url = if (ep.port == 443) "https://${ep.host}/" else "https://${ep.host}:${ep.port}/"
            val req = Request.Builder()
                .url(url)
                .header("Authorization", authHeader)
                .header("User-Agent", "okhttp/4.12.0")
                .header("Accept", "*/*")
                .get()
                .build()

            http.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@withContext null
                val bodyB64 = resp.body?.string()?.trim().orEmpty()
                if (bodyB64.isEmpty()) return@withContext null
                val ct = Base64.decode(bodyB64, Base64.DEFAULT)
                if (ct.size < 17) return@withContext null

                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, aesIv))
                cipher.updateAAD(aad)
                val plain = cipher.doFinal(ct)
                val info = JSONObject(String(plain, Charsets.UTF_8))
                val uuid = info.optString("uuid")
                if (uuid.isBlank()) return@withContext null
                AuthInfo(
                    uuid = uuid,
                    token = info.optString("token"),
                    wsPath = info.optString("wsPath", "/").ifBlank { "/" },
                    grpcServiceName = info.optString("grpcServiceName", ""),
                    latencyMs = (System.currentTimeMillis() - t0).toInt(),
                )
            }
        } catch (e: Exception) {
            Log.d(TAG, "auth failed for ${ep.host}: ${e.javaClass.simpleName}")
            null
        }
    }

    fun buildVmessUri(ep: ArgoEndpoint, auth: AuthInfo, cleanIp: String): String {
        val grpc = ep.protocol == "B" && auth.grpcServiceName.isNotBlank()
        val obj = JSONObject().apply {
            put("v", "2")
            put("ps", "Parseh Argo • ${ep.host}")
            put("add", cleanIp.ifBlank { ep.host })
            put("port", ep.port.toString())
            put("id", auth.uuid)
            put("aid", "0")
            put("scy", "auto")
            put("net", if (grpc) "grpc" else "ws")
            put("type", if (grpc) "gun" else "none")
            put("host", ep.host)
            put("path", if (grpc) auth.grpcServiceName else auth.wsPath)
            put("tls", "tls")
            put("sni", ep.host)
            put("alpn", if (grpc) "h2" else "http/1.1")
            put("fp", "chrome")
        }
        return "vmess://" + Base64.encodeToString(obj.toString().toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
    }

    /**
     * Probes top Bridges/Public/Falcon servers in batches until a live authenticated VMess session is built.
     */
    suspend fun connectBestOrTarget(context: Context, target: ArgoEndpoint? = null): Pair<ArgoEndpoint, String>? =
        withContext(Dispatchers.IO) {
            val all = if (_state.value.endpoints.isEmpty()) loadEndpoints(context) else _state.value.endpoints
            _state.update { it.copy(statusMessage = "در حال یافتن سریع‌ترین IP تمیز کلودفلر...", connectingHost = target?.host ?: "auto") }
            val (bestCleanIp, _) = CfEdgePassManager.scanBestCleanIp(1600)
            _state.update { it.copy(cleanIp = bestCleanIp) }

            val candidates = if (target != null) listOf(target) else {
                // Prioritize user endpoints, then bridges ("b"), then public ("p"), then falcons ("f")
                (all.filter { it.kind == "u" } +
                    all.filter { it.kind == "b" }.take(14) +
                    all.filter { it.kind == "p" }.take(10) +
                    all.filter { it.kind == "f" }.take(6)).distinctBy { it.host }
            }

            for (batch in candidates.chunked(6)) {
                _state.update { it.copy(statusMessage = "احراز هویت رمزنگاری‌شده با ${batch.first().host}...") }
                val results = coroutineScope {
                    batch.map { ep ->
                        async {
                            val auth = authenticate(ep, bestCleanIp, 6500L)
                            if (auth != null) Pair(ep.copy(latencyMs = auth.latencyMs), auth) else null
                        }
                    }.awaitAll().filterNotNull()
                }
                val winner = results.minByOrNull { it.second.latencyMs }
                if (winner != null) {
                    val (winEp, winAuth) = winner
                    val vmess = buildVmessUri(winEp, winAuth, bestCleanIp)
                    _state.update {
                        it.copy(
                            connectingHost = null,
                            statusMessage = "متصل به ${winEp.host} (${winEp.country} • ${winAuth.latencyMs}ms)",
                            endpoints = it.endpoints.map { item -> if (item.host == winEp.host) winEp else item },
                        )
                    }
                    return@withContext winEp to vmess
                }
            }

            _state.update {
                it.copy(
                    connectingHost = null,
                    statusMessage = "هیچ پلی در این لحظه پاسخ نداد؛ پل یا فالکن جدید وارد کنید.",
                )
            }
            null
        }

    /** Sweep top 18 endpoints and update their measured auth latency. */
    suspend fun sweepEndpoints(context: Context) = withContext(Dispatchers.IO) {
        if (_state.value.testing) return@withContext
        val all = if (_state.value.endpoints.isEmpty()) loadEndpoints(context) else _state.value.endpoints
        _state.update { it.copy(testing = true, statusMessage = "در حال سنجش پل‌ها و سرورهای آرگو...") }
        val (cleanIp, _) = CfEdgePassManager.scanBestCleanIp(1500)
        val probeSet = all.take(18)
        val latencyMap = HashMap<String, Int>()
        for (chunk in probeSet.chunked(6)) {
            val res = coroutineScope {
                chunk.map { ep ->
                    async {
                        val a = authenticate(ep, cleanIp, 5500L)
                        if (a != null) ep.host to a.latencyMs else null
                    }
                }.awaitAll().filterNotNull()
            }
            res.forEach { (h, ms) -> latencyMap[h] = ms }
        }
        val sorted = all.map { ep ->
            val ms = latencyMap[ep.host]
            if (ms != null) ep.copy(latencyMs = ms) else ep
        }.sortedWith(compareBy<ArgoEndpoint> { if (it.latencyMs > 0) 0 else 1 }.thenBy { if (it.latencyMs > 0) it.latencyMs else Int.MAX_VALUE })
        _state.update {
            it.copy(
                testing = false,
                cleanIp = cleanIp,
                endpoints = sorted,
                statusMessage = "${latencyMap.size} پل/سرور فعال آرگو تأیید شد.",
            )
        }
    }
}
