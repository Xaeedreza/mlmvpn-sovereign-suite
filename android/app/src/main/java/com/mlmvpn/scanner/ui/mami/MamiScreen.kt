package com.mlmvpn.scanner.ui.mami

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mlmvpn.scanner.MyVpnService
import com.mlmvpn.scanner.data.ScanGuard
import com.mlmvpn.scanner.engines.mami.MamiEngine
import com.mlmvpn.scanner.ui.settings.Ios
import com.mlmvpn.scanner.ui.settings.IosScreen
import com.mlmvpn.scanner.ui.settings.SettingsFooter
import com.mlmvpn.scanner.ui.settings.SettingsGroup
import com.mlmvpn.scanner.ui.settings.SettingsSectionHeader
import com.mlmvpn.scanner.utils.LocalPort
import com.mlmvpn.scanner.utils.NetworkSettings
import com.mlmvpn.scanner.utils.SafeStart
import kotlinx.coroutines.launch

@Composable
fun MamiScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) { MamiEngine.init(context) }

    val st by MamiEngine.state.collectAsState()
    val vpnPhase by MyVpnService.connectionPhaseFlow.collectAsState()
    val vpnNode by MyVpnService.connectedNodeIdFlow.collectAsState()

    val isOurs = vpnNode == MamiEngine.NODE_ID
    val isActive = isOurs && vpnPhase == MyVpnService.Phase.CONNECTED
    val isConnecting = st.busy || (isOurs && vpnPhase == MyVpnService.Phase.CONNECTING)

    var pendingUri by remember { mutableStateOf<String?>(null) }
    val ParsehTurquoise = Color(0xFF00D2C6)
    val ParsehGold = Color(0xFFF5AF4B)

    fun startVpn(uri: String) {
        val intent = Intent(context, MyVpnService::class.java).apply {
            putExtra("NODE_URI", uri)
            putExtra("NODE_ID", MamiEngine.NODE_ID)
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

    fun toggleConnect() {
        if (isActive || (isOurs && vpnPhase == MyVpnService.Phase.CONNECTING)) {
            SafeStart.service(context, Intent(context, MyVpnService::class.java).apply { action = "STOP" })
            return
        }
        ScanGuard.run(ScanGuard.Reason.CONNECT_VPN) {
            scope.launch {
                val uri = MamiEngine.buildConnectUri(context)
                if (uri == null) {
                    Toast.makeText(context, "پاسخی از سرورهای این روش دریافت نشد؛ روش دیگری را برگزینید", Toast.LENGTH_LONG).show()
                    return@launch
                }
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
        title = "مامی (۶ روش هوشمند)",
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
                        if (isActive) listOf(Color(0xFF0A4E4A), Color(0xFF06252B))
                        else listOf(Color(0xFF231836), Color(0xFF0E1220)),
                    ),
                )
                .border(
                    width = 1.dp,
                    color = if (isActive) ParsehTurquoise.copy(alpha = 0.7f) else ParsehGold.copy(alpha = 0.38f),
                    shape = RoundedCornerShape(22.dp),
                )
                .clickable(enabled = !st.busy) { toggleConnect() }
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
                            isActive -> "مامی پرسه متصل است (${st.selectedMethod.titleFa})"
                            isConnecting -> "در حال برقراری نشست مامی..."
                            else -> "اتصال به شبکه مامی"
                        },
                        color = Color.White,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = st.stepMessage,
                        color = Color.White.copy(alpha = 0.80f),
                        fontSize = 12.sp,
                        lineHeight = 18.sp,
                    )
                }
            }
        }

        SettingsSectionHeader("انتخاب یکی از ۶ روش اتصال مامی")
        SettingsGroup {
            MamiEngine.Method.entries.forEachIndexed { idx, m ->
                val sel = st.selectedMethod == m
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { MamiEngine.selectMethod(context, m) }
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        Icons.Default.AutoAwesome,
                        contentDescription = null,
                        tint = if (sel) ParsehTurquoise else ParsehGold,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(m.titleFa, color = Ios.Label, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = m.badge,
                                color = ParsehTurquoise,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                        Spacer(Modifier.height(2.dp))
                        Text(m.descFa, color = Ios.SecondaryLabel, fontSize = 11.sp, lineHeight = 16.sp)
                    }
                    RadioButton(
                        selected = sel,
                        onClick = { MamiEngine.selectMethod(context, m) },
                        colors = RadioButtonDefaults.colors(selectedColor = ParsehTurquoise),
                    )
                }
                if (idx < MamiEngine.Method.entries.lastIndex) {
                    Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
                }
            }
        }

        SettingsFooter("موتور مامی ۶ لایهٔ ارتباطی (کاتالوگ امضاشدهٔ ECDSA/RSA-3072، پل اختصاصی، لیون، سان، هوشمند و تایگر) را همراه با سپر پیش‌فرض ضدتحریم پرسه اجرا می‌کند.")
        Spacer(Modifier.height(24.dp))
    }
}
