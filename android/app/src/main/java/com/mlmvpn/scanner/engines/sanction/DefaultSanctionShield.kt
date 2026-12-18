package com.mlmvpn.scanner.engines.sanction

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.preference.PreferenceManager
import org.json.JSONArray
import org.json.JSONObject

/**
 * Global Default Anti-Sanction Shield («سپر پیش‌فرض ضدتحریم روی همهٔ اتصالات») — Parseh v3.0.
 *
 * Enabled by default (`true`) so that whenever ANY VPN tunnel connects (and Android's VPN key
 * icon appears):
 *  - Foreign/Cloud tunnels resolve all sanctioned domains through encrypted DoH (`1.1.1.1`)
 *    INSIDE the tunnel (`outboundTag = proxy`) instead of leaking plaintext UDP:53 to the
 *    Iranian ISP (which triggers Geo-DNS sanction blocks on Google, OpenAI, Claude, Docker, etc.),
 *    and force sanctioned traffic strictly through the foreign exit before any bypass rule.
 *  - Server-free Direct Anti-DPI tunnels automatically resolve sanctioned domains through
 *    Iranian anti-sanction DoH proxies (Shecan / 403.online) so developer, store, and gaming
 *    services bypass IP geo-blocks automatically.
 */
object DefaultSanctionShield {

    private const val PREF_ENABLED = "parseh_default_anti_sanction_v1"

    var enabled by mutableStateOf(true)
        private set

    val CORE_SANCTIONED_DOMAINS: List<String> = listOf(
        "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
        "anthropic.com", "claude.ai",
        "gemini.google.com", "aistudio.google.com", "makersuite.google.com",
        "generativelanguage.googleapis.com", "ai.google.dev", "labs.google", "deepmind.com",
        "copilot.microsoft.com", "githubcopilot.com", "github.com", "gitlab.com",
        "openrouter.ai", "perplexity.ai", "poe.com", "huggingface.co", "deepseek.com", "x.ai", "grok.com",
        "docker.com", "docker.io", "registry-1.docker.io", "npmjs.com", "registry.npmjs.org", "pypi.org",
        "jetbrains.com", "nvidia.com", "oracle.com",
        "developer.android.com", "android.com", "dl.google.com", "maven.google.com",
        "play.google.com", "googleapis.com", "firebase.google.com", "cloud.google.com",
        "flutter.dev", "dart.dev", "pub.dev",
        "unity.com", "unrealengine.com", "epicgames.com",
        "steampowered.com", "steamcommunity.com", "store.steampowered.com",
        "riotgames.com", "playstation.com", "xbox.com", "discord.com", " discord.gg".trim(),
        "spotify.com", "canva.com", "figma.com", "notion.so", "slack.com", "atlassian.com",
        "vercel.com", "netlify.com", "digitalocean.com", "supabase.com", "mongodb.com",
        "kaggle.com", "coursera.org", "udemy.com", "edx.org", "grammarly.com", "cursor.com",
    )

    @Volatile
    private var cachedMatchers: List<String>? = null

    fun init(context: Context) {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        enabled = prefs.getBoolean(PREF_ENABLED, true)
        if (cachedMatchers == null) {
            val merged = LinkedHashSet<String>(CORE_SANCTIONED_DOMAINS)
            runCatching {
                val raw = context.assets.open("sanction_domains.json").bufferedReader().use { it.readText() }
                val arr = JSONObject(raw).optJSONArray("domains")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val d = arr.optString(i).trim().lowercase()
                        if (d.isNotEmpty()) merged.add(d)
                    }
                }
            }
            cachedMatchers = merged.map { "domain:$it" }
        }
    }

    fun setEnabled(context: Context, on: Boolean) {
        PreferenceManager.getDefaultSharedPreferences(context).edit()
            .putBoolean(PREF_ENABLED, on).apply()
        enabled = on
    }

    fun xrayDomainMatchersJson(): JSONArray {
        val list = cachedMatchers ?: CORE_SANCTIONED_DOMAINS.map { "domain:$it" }
        return JSONArray().apply { list.forEach { put(it) } }
    }
}
