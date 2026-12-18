package com.mlmvpn.scanner.ui.argo

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mlmvpn.scanner.MyVpnService
import com.mlmvpn.scanner.data.ScanGuard
import com.mlmvpn.scanner.engines.argo.ArgoEngine
import com.mlmvpn.scanner.ui.settings.Ios
import com.mlmvpn.scanner.ui.settings.IosScreen
import com.mlmvpn.scanner.ui.settings.SettingsActionRow
import com.mlmvpn.scanner.ui.settings.SettingsFooter
import com.mlmvpn.scanner.ui.settings.SettingsGroup
import com.mlmvpn.scanner.ui.settings.SettingsSectionHeader
import com.mlmvpn.scanner.utils.LocalPort
import com.mlmvpn.scanner.utils.NetworkSettings
import com.mlmvpn.scanner.utils.SafeStart
import kotlinx.coroutines.launch

@Composable
fun ArgoScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) { ArgoEngine.loadEndpoints(context) }

    val st by ArgoEngine.state.collectAsState()
    val vpnPhase by MyVpnService.connectionPhaseFlow.collectAsState()
    val vpnNode by MyVpnService.connectedNodeIdFlow.collectAsState()

    val isOurs = vpnNode == ArgoEngine.NODE_ID
    val isActive = isOurs && vpnPhase == MyVpnService.Phase.CONNECTED
    val isConnecting = (isOurs && vpnPhase == MyVpnService.Phase.CONNECTING) || st.connectingHost != null

    var bridgeInput by remember { mutableStateOf("") }
    var pendingUri by remember { mutableStateOf<String?>(null) }

    val ParsehTurquoise = Color(0xFF00D2C6)
    val ParsehGold = Color(0xFFF5AF4B)

    fun startVpn(uri: String) {
        val intent = Intent(context, MyVpnService::class.java).apply {
            putExtra("NODE_URI", uri)
            putExtra("NODE_ID", ArgoEngine.NODE_ID)
            putExtra("MTU_PROFILE", NetworkSettings.Method.V2RAY.id)
            putExtra("PROXY_MODE", NetworkSettings.proxyMode(context))
            putExtra("LOCAL_PORT", LocalPort.getString(context))
        }
        SafeStart.service(context, intent)
    }

    val vpnPrepare = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            pendingUri?.let { startVpn(it) }
        }
        pendingUri = null
    }

    fun connectArgo(target: ArgoEngine.ArgoEndpoint? = null) {
        if (isActive && target == null) {
            SafeStart.service(context, Intent(context, MyVpnService::class.java).apply { action = "STOP" })
            return
        }
        ScanGuard.run(ScanGuard.Reason.CONNECT_VPN) {
            scope.launch {
                val res = ArgoEngine.connectBestOrTarget(context, target)
                if (res == null) {
                    Toast.makeText(context, "اتصال آرگو برقرار نشد؛ سنجش پل‌ها یا افزودن پل جدید را امتحان کنید", Toast.LENGTH_LONG).show()
                    return@launch
                }
                val uri = res.second
                val prep = try { VpnService.prepare(context) } catch (_: Exception) { null }
                if (prep != null) {
                    pendingUri = uri
                    vpnPrepare.launch(prep)
                } else {
                    startVpn(uri)
                }
            }
        }
    }

    IosScreen(
        title = "آرگو VPN (پل‌ها و فالکن)",
        onBack = onBack,
    ) {
        // Hero card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp)
                .clip(RoundedCornerShape(22.dp))
                .background(
                    Brush.linearGradient(
                        if (isActive) listOf(Color(0xFF0B4E4A), Color(0xFF07262C))
                        else listOf(Color(0xFF1F1A38), Color(0xFF0E1222)),
                    ),
                )
                .border(
                    width = 1.dp,
                    color = if (isActive) ParsehTurquoise.copy(alpha = 0.7f) else ParsehGold.copy(alpha = 0.38f),
                    shape = RoundedCornerShape(22.dp),
                )
                .clickable(enabled = !isConnecting) { connectArgo(null) }
                .padding(20.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(56.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(if (isActive) ParsehTurquoise.copy(alpha = 0.22f) else ParsehGold.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center,
                ) {
                    if (isConnecting) {
                        CircularProgressIndicator(modifier = Modifier.size(26.dp), color = ParsehTurquoise, strokeWidth = 2.5.dp)
                    } else {
                        Icon(
                            Icons.Default.PowerSettingsNew,
                            contentDescription = null,
                            tint = if (isActive) ParsehTurquoise else ParsehGold,
                            modifier = Modifier.size(28.dp),
                        )
                    }
                }
                Spacer(Modifier.width(16.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = when {
                            isActive -> "آرگو پرسه متصل است"
                            isConnecting -> "در حال احراز هویت RSA-OAEP آرگو..."
                            else -> "اتصال هوشمند آرگو VPN"
                        },
                        color = Color.White,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = st.statusMessage,
                        color = Color.White.copy(alpha = 0.80f),
                        fontSize = 12.sp,
                        lineHeight = 18.sp,
                    )
                }
            }
        }

        // Custom Bridge Block or Falcon Domain Input
        SettingsSectionHeader("افزودن بلاک پل آرگو یا دامنه فالکن")
        SettingsGroup {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                BasicTextField(
                    value = bridgeInput,
                    onValueChange = { bridgeInput = it },
                    textStyle = TextStyle(color = Ios.Label, fontSize = 13.sp),
                    cursorBrush = SolidColor(ParsehTurquoise),
                    maxLines = 4,
                    modifier = Modifier.weight(1f),
                    decorationBox = { inner ->
                        if (bridgeInput.isEmpty()) {
                            Text("بلاک -----BEGIN ARGO VPN BRIDGE BLOCK----- یا دامنه فالکن...", color = Ios.SecondaryLabel, fontSize = 13.sp)
                        }
                        inner()
                    },
                )
                Spacer(Modifier.width(8.dp))
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(ParsehTurquoise)
                        .clickable {
                            val added = ArgoEngine.addUserEndpoint(context, bridgeInput)
                            if (added != null) {
                                bridgeInput = ""
                                Toast.makeText(context, "پل/فالکن اضافه شد: ${added.host}", Toast.LENGTH_SHORT).show()
                            } else {
                                Toast.makeText(context, "متن پل آرگو یا دامنه فالکن معتبر نیست", Toast.LENGTH_SHORT).show()
                            }
                        }
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Icon(Icons.Default.Add, contentDescription = null, tint = Color(0xFF07121A), modifier = Modifier.size(18.dp))
                }
            }
            Box(Modifier.fillMaxWidth().padding(start = 16.dp).height(0.5.dp).background(Ios.Separator))
            SettingsActionRow(
                label = "سنجش زندهٔ پل‌ها و سرورهای آرگو",
                icon = Icons.Default.Radar,
                tint = ParsehGold,
                busy = st.testing,
                onClick = { scope.launch { ArgoEngine.sweepEndpoints(context) } },
            )
        }

        // Endpoint list
        SettingsSectionHeader("فهرست پل‌ها و سرورهای آرگو (${st.endpoints.size})")
        SettingsGroup {
            val shown = st.endpoints.take(35)
            shown.forEachIndexed { idx, ep ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !isConnecting) { connectArgo(ep) }
                        .padding(horizontal = 16.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        Icons.Default.Bolt,
                        contentDescription = null,
                        tint = if (ep.latencyMs > 0) Ios.Green else ParsehGold,
                        modifier = Modifier.size(19.dp),
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text("${ep.kindLabelFa} • ${ep.country}", color = Ios.Label, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                        Text(ep.host, color = Ios.SecondaryLabel, fontSize = 11.sp)
                    }
                    Text(
                        text = if (ep.latencyMs > 0) "${ep.latencyMs} ms" else "اتصال",
                        color = if (ep.latencyMs > 0) Ios.Green else ParsehTurquoise,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                if (idx < shown.lastIndex) {
                    Box(Modifier.fillMaxWidth().padding(start = 45.dp).height(0.5.dp).background(Ios.Separator))
                }
            }
        }

        SettingsFooter("موتور آرگو در پرسه از پروتکل اصلی Argo Authenticator v3 (رمزنگاری RSA-OAEP + AES-256-GCM) روی لبهٔ آی‌پی تمیز کلودفلر استفاده می‌کند.")
        Spacer(Modifier.height(24.dp))
    }
}
