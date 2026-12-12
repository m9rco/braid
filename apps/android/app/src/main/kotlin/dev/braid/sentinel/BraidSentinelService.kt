package dev.braid.sentinel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder

data class AndroidPolitenessState(
    val isCharging: Boolean,
    val batteryPct: Int,
    val onUnmeteredWifi: Boolean,
) {
    /**
     * Strict Android compute gate matching Braid's P2 mobile policy:
     * only accept compute tasks when plugged in, >=80% charged, and on Wi-Fi.
     */
    val eligibleForScavengerCompute: Boolean
        get() = isCharging && batteryPct >= 80 && onUnmeteredWifi
}

/**
 * Low-power 24x7 Android Foreground Service keeping Braid Sentinel alive through Doze mode.
 */
class BraidSentinelService : Service() {

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureNotificationChannel()
        val state = readPolitenessState(this)
        val statusText = if (state.eligibleForScavengerCompute) {
            "Sentinel Online · Charging Compute Ready (${state.batteryPct}%)"
        } else {
            "Sentinel Online · Low-Power WoL/Witness Mode (${state.batteryPct}%)"
        }
        startForeground(NOTIFICATION_ID, buildNotification(statusText))
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun ensureNotificationChannel() {
        val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Braid Mesh Sentinel",
            NotificationManager.IMPORTANCE_LOW
        )
        mgr.createNotificationChannel(channel)
    }

    private fun buildNotification(content: String): Notification {
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Braid Mesh Sentinel")
            .setContentText(content)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "braid_sentinel_channel"
        private const val NOTIFICATION_ID = 7420

        fun readPolitenessState(context: Context): AndroidPolitenessState {
            val battIntent = context.registerReceiver(
                null,
                IntentFilter(Intent.ACTION_BATTERY_CHANGED)
            )
            val status = battIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
            val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
                status == BatteryManager.BATTERY_STATUS_FULL
            val level = battIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, 0) ?: 0
            val scale = battIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
            val pct = if (scale > 0) (level * 100) / scale else 0

            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val caps = cm.getNetworkCapabilities(cm.activeNetwork)
            val onWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)

            return AndroidPolitenessState(
                isCharging = isCharging,
                batteryPct = pct,
                onUnmeteredWifi = onWifi
            )
        }
    }
}
