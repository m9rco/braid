package dev.braid.sentinel

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL

/**
 * Pure-Kotlin LAN/WAN helper + optional native `libbraid_ffi.so` JNI bridge.
 * Enables 24x7 Android Sentinel capabilities: Wake-on-LAN magic packets for sleeping
 * Home Windows GPUs, HITL approval decisions, and mode switching.
 */
object BraidNativeBridge {

    fun parseMac(mac: String): ByteArray {
        val parts = mac.trim().replace('-', ':').split(':')
        require(parts.size == 6) { "Invalid MAC address: $mac" }
        return ByteArray(6) { idx -> parts[idx].toInt(16).toByte() }
    }

    /**
     * Broadcasts a 102-byte Wake-on-LAN L2 Magic Packet (`6x0xFF + 16xMAC`) on UDP port 9.
     */
    suspend fun sendWakeOnLan(macAddress: String, broadcastIp: String = "255.255.255.255"): String =
        withContext(Dispatchers.IO) {
            val mac = parseMac(macAddress)
            val packetBytes = ByteArray(102)
            for (i in 0 until 6) packetBytes[i] = 0xFF.toByte()
            for (i in 0 until 16) {
                System.arraycopy(mac, 0, packetBytes, 6 + i * 6, 6)
            }
            DatagramSocket().use { socket ->
                socket.broadcast = true
                val addr = InetAddress.getByName(broadcastIp)
                socket.send(DatagramPacket(packetBytes, packetBytes.size, addr, 9))
            }
            "Sent WoL magic packet to $macAddress via $broadcastIp:9"
        }

    suspend fun getJson(urlStr: String): String = withContext(Dispatchers.IO) {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 3000
            readTimeout = 4000
        }
        conn.inputStream.bufferedReader().use { it.readText() }
    }

    suspend fun postJson(urlStr: String, jsonBody: String): String = withContext(Dispatchers.IO) {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 3000
            readTimeout = 4000
            setRequestProperty("Content-Type", "application/json")
        }
        conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }
        conn.inputStream.bufferedReader().use { it.readText() }
    }
}
