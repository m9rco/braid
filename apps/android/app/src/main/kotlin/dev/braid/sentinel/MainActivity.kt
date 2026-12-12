package dev.braid.sentinel

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val initialState = BraidSentinelService.readPolitenessState(this)
        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    SentinelScreen(
                        politeness = initialState,
                        onStartSentinel = {
                            startForegroundService(Intent(this, BraidSentinelService::class.java))
                        }
                    )
                }
            }
        }
    }
}

@Composable
fun SentinelScreen(
    politeness: AndroidPolitenessState,
    onStartSentinel: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var daemonUrl by remember { mutableStateOf("http://127.0.0.1:7420") }
    var windowsMac by remember { mutableStateOf("AA:BB:CC:DD:EE:FF") }
    var outputLog by remember { mutableStateOf("Ready.") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Braid Android Sentinel", style = MaterialTheme.typography.headlineSmall)

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Device Power & Network Gate", style = MaterialTheme.typography.titleMedium)
                Text("Battery: ${politeness.batteryPct}% · Charging: ${politeness.isCharging}")
                Text("Unmetered Wi-Fi: ${politeness.onUnmeteredWifi}")
                Text(
                    if (politeness.eligibleForScavengerCompute)
                        "Status: P2 Scavenger Compute ENABLED"
                    else
                        "Status: Low-Power WoL / Witness Only"
                )
                Button(onClick = onStartSentinel) {
                    Text("Start 24x7 Foreground Sentinel")
                }
            }
        }

        OutlinedTextField(
            value = daemonUrl,
            onValueChange = { daemonUrl = it },
            label = { Text("Braid Mesh Gateway URL") },
            modifier = Modifier.fillMaxWidth()
        )

        OutlinedTextField(
            value = windowsMac,
            onValueChange = { windowsMac = it },
            label = { Text("Home Windows GPU MAC (Wake-on-LAN)") },
            modifier = Modifier.fillMaxWidth()
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
                scope.launch {
                    outputLog = runCatching {
                        BraidNativeBridge.sendWakeOnLan(windowsMac)
                    }.getOrElse { "Error: ${it.message}" }
                }
            }) {
                Text("Wake Windows GPU")
            }

            Button(onClick = {
                scope.launch {
                    outputLog = runCatching {
                        BraidNativeBridge.getJson("$daemonUrl/api/v1/status").take(300)
                    }.getOrElse { "Error: ${it.message}" }
                }
            }) {
                Text("Check Mesh Status")
            }
        }

        Text(outputLog, style = MaterialTheme.typography.bodySmall)
    }
}
