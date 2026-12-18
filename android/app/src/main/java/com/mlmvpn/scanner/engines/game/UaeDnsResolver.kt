package com.mlmvpn.scanner.engines.game

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.URLEncoder
import java.util.concurrent.TimeUnit

/**
 * Anti-Sanction & Game Dedicated DoH Resolver for Parseh.
 *
 * Replaces the retired static RFC-5737 dummy endpoint with live anti-sanction DoH resolvers
 * (Shecan, 403.online, Electro, Cloudflare) speaking RFC 8484 JSON (`application/dns-json`).
 */
object UaeDnsResolver {

    private const val TAG = "UaeDnsResolver"

    private val DOH_JSON_ENDPOINTS = listOf(
        "https://free.shecan.ir/dns-query",
        "https://dns.403.online/dns-query",
        "https://electro.ir/dns-query",
        "https://1.1.1.1/dns-query",
    )

    private val client by lazy {
        OkHttpClient.Builder()
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)
            .build()
    }

    suspend fun resolve(hostname: String, region: String = "AE"): List<String> =
        withContext(Dispatchers.IO) {
            val cleanHost = hostname.trim().lowercase()
            if (cleanHost.isEmpty()) return@withContext emptyList()
            val enc = URLEncoder.encode(cleanHost, "UTF-8")
            for (base in DOH_JSON_ENDPOINTS) {
                try {
                    val req = Request.Builder()
                        .url("$base?name=$enc&type=A")
                        .header("Accept", "application/dns-json")
                        .get()
                        .build()
                    client.newCall(req).execute().use { resp ->
                        if (!resp.isSuccessful) return@use
                        val body = resp.body?.string().orEmpty()
                        if (body.isBlank()) return@use
                        val answers = JSONObject(body).optJSONArray("Answer") ?: return@use
                        val ips = mutableListOf<String>()
                        for (i in 0 until answers.length()) {
                            val a = answers.optJSONObject(i) ?: continue
                            if (a.optInt("type") == 1) {
                                val ip = a.optString("data").trim()
                                if (ip.isNotEmpty() && !ip.startsWith("10.10.")) ips.add(ip)
                            }
                        }
                        if (ips.isNotEmpty()) return@withContext ips
                    }
                } catch (e: Exception) {
                    Log.d(TAG, "DoH endpoint failed (${e.javaClass.simpleName})")
                }
            }
            emptyList()
        }
}
