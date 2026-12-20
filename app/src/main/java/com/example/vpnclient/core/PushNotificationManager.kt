package com.example.vpnclient.core

import android.Manifest
import android.app.AlarmManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.example.vpnclient.BuildConfig
import com.example.vpnclient.MainActivity
import com.example.vpnclient.R
import com.example.vpnclient.service.PushAlarmReceiver
import com.example.vpnclient.service.PushPollJobService
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.ui.AppTheme
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.FilterOutputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class PushMessage(
    val id: String,
    val title: String,
    val body: String,
    val actionUrl: String = "",
    val receivedAt: String = ""
)

object PushNotificationManager {
    private const val PREFS_PUSH = "kpc_push_notif_prefs"
    private const val KEY_SEEN_IDS = "push_seen_ids_json"
    private const val KEY_HISTORY = "push_history_json"
    private const val CHANNEL_ID = "kpc_push_broadcast_v1"
    private const val JOB_ID = 4091
    private const val ALARM_REQ_CODE = 4092
    private const val JOB_ID_IMMEDIATE = 4093
    private const val ACTION_PUSH_POLL = "com.example.vpnclient.ACTION_PUSH_POLL"
    private const val ALARM_INTERVAL_MS = 60L * 60L * 1000L
    private const val MAX_FEED_BYTES = 32 * 1024

    private val lastPollAttemptMs = java.util.concurrent.atomic.AtomicLong(0L)
    private val deliverLock = Any()

    private val PUSH_MIRRORS: List<String> = listOf(
        BuildConfig.KPC_PUSH_MIRROR_1,
        BuildConfig.KPC_PUSH_MIRROR_2
    ).map { it.trim() }.filter { it.isNotBlank() }
    private val CLEAN_IPS = listOf(
        "162.159.135.42",
        "104.18.2.161",
        "188.114.96.3",
        "172.64.155.209"
    )



    fun ensureChannelCreated(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                val nm = context.applicationContext.getSystemService(NotificationManager::class.java) ?: return
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    "KeepConnect Pro Announcements",
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {
                    description = "Broadcast announcements & updates from KeepConnect Pro"
                    enableVibration(true)
                    setShowBadge(true)
                }
                nm.createNotificationChannel(ch)
            } catch (_: Throwable) {}
        }
    }

    fun canPostNotifications(context: Context): Boolean {
        val ctx = context.applicationContext
        if (Build.VERSION.SDK_INT >= 33) {
            val granted = ContextCompat.checkSelfPermission(
                ctx, Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return false
        }
        return try {
            val nm = ctx.getSystemService(NotificationManager::class.java)
            nm?.areNotificationsEnabled() != false
        } catch (_: Throwable) {
            true
        }
    }

    fun scheduleBackgroundPolling(context: Context) {
        val ctx = context.applicationContext
        ensureChannelCreated(ctx)
        // Layer 1: Doze-safe AlarmManager wakeup every 5 minutes (works even when app is closed)
        try {
            val am = ctx.getSystemService(Context.ALARM_SERVICE) as? AlarmManager
            val alarmIntent = Intent(ctx, PushAlarmReceiver::class.java).apply {
                action = ACTION_PUSH_POLL
            }
            val pi = PendingIntent.getBroadcast(
                ctx,
                ALARM_REQ_CODE,
                alarmIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val triggerAt = SystemClock.elapsedRealtime() + ALARM_INTERVAL_MS
            am?.setWindow(AlarmManager.ELAPSED_REALTIME, triggerAt, 15L * 60L * 1000L, pi)
        } catch (_: Throwable) {}
        // Layer 2: Persisted JobScheduler backup every 60 minutes (Doze & battery friendly)
        try {
            val js = ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
            if (js.getPendingJob(JOB_ID) == null) {
                val component = ComponentName(ctx, PushPollJobService::class.java)
                val builder = JobInfo.Builder(JOB_ID, component)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPeriodic(60L * 60L * 1000L)
                try { builder.setPersisted(true) } catch (_: Throwable) {}
                js.schedule(builder.build())
            }
        } catch (_: Throwable) {}
    }

    fun triggerImmediatePollJob(context: Context) {
        val ctx = context.applicationContext
        try {
            val js = ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
            val component = ComponentName(ctx, PushPollJobService::class.java)
            val builder = JobInfo.Builder(JOB_ID_IMMEDIATE, component)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setMinimumLatency(0L)
                .setOverrideDeadline(15_000L)
            js.schedule(builder.build())
        } catch (_: Throwable) {}
    }


    private class FragmentStream(out: OutputStream) : FilterOutputStream(out) {
        private var remaining = 512
        override fun write(b: ByteArray, off: Int, len: Int) {
            if (remaining > 0 && len > 0) {
                var pos = off
                val end = off + len
                while (pos < end) {
                    val step = if (remaining > 0) (end - pos).coerceAtMost(7) else end - pos
                    out.write(b, pos, step)
                    out.flush()
                    pos += step
                    if (remaining > 0) {
                        remaining = (remaining - step).coerceAtLeast(0)
                        if (pos < end) try { Thread.sleep(4) } catch (_: Throwable) {}
                    }
                }
            } else {
                out.write(b, off, len)
            }
        }
    }

    private fun findBytes(haystack: ByteArray, needle: ByteArray, startIdx: Int = 0): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        outer@ for (i in startIdx..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private fun decodeChunkedHttpBytes(rawBytes: ByteArray): Pair<Int, String> {
        val sepBytes = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
        val crlf = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte())
        val sep = findBytes(rawBytes, sepBytes, 0)
        if (sep < 0) return 0 to ""
        val hdrText = String(rawBytes, 0, sep, Charsets.ISO_8859_1)
        val statusCode = hdrText.lineSequence().firstOrNull().orEmpty().split(" ").getOrNull(1)?.toIntOrNull() ?: 0
        val bodyStart = sep + 4
        if (!hdrText.lowercase().contains("transfer-encoding: chunked")) {
            return statusCode to String(rawBytes, bodyStart, rawBytes.size - bodyStart, Charsets.UTF_8).trim()
        }
        val out = ByteArrayOutputStream()
        var pos = bodyStart
        while (pos < rawBytes.size) {
            val lineEnd = findBytes(rawBytes, crlf, pos)
            if (lineEnd < 0) break
            val szHex = String(rawBytes, pos, lineEnd - pos, Charsets.ISO_8859_1).substringBefore(";").trim()
            val sz = szHex.toIntOrNull(16) ?: break
            if (sz == 0) break
            val chunkStart = lineEnd + 2
            val avail = (rawBytes.size - chunkStart).coerceAtLeast(0)
            val take = sz.coerceAtMost(avail)
            out.write(rawBytes, chunkStart, take)
            pos = (chunkStart + take + 2).coerceAtMost(rawBytes.size)
        }
        return statusCode to String(out.toByteArray(), Charsets.UTF_8).trim()
    }

    private fun fetchJsonDirect(urlStr: String, viaSocks: Boolean): String? {
        var conn: HttpURLConnection? = null
        return try {
            val u = URL(urlStr)
            if (!viaSocks) {
                val sysIp = try { InetAddress.getByName(u.host).hostAddress.orEmpty() } catch (_: Throwable) { "" }
                if (sysIp.startsWith("10.10.") || sysIp.startsWith("127.")) return null
            }
            conn = if (viaSocks) {
                val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", CoreBridge.getActiveSocks5Port()))
                u.openConnection(proxy) as HttpURLConnection
            } else {
                u.openConnection() as HttpURLConnection
            }
            conn.useCaches = false
            conn.instanceFollowRedirects = true
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            conn.setRequestProperty("User-Agent", "KeepConnect/3.0")
            conn.setRequestProperty("Cache-Control", "no-cache, no-store")
            if (conn.responseCode !in 200..299) return null
            val bos = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            var total = 0
            conn.inputStream.use { inp ->
                while (total < MAX_FEED_BYTES) {
                    val r = inp.read(buf, 0, minOf(buf.size, MAX_FEED_BYTES - total))
                    if (r <= 0) break
                    bos.write(buf, 0, r)
                    total += r
                }
            }
            String(bos.toByteArray(), Charsets.UTF_8).trim().ifEmpty { null }
        } catch (_: Throwable) {
            null
        } finally {
            try { conn?.disconnect() } catch (_: Throwable) {}
        }
    }

    private fun fetchJsonFragmentedCleanIp(urlStr: String): String? {
        val u = try { URL(urlStr) } catch (_: Throwable) { return null }
        val host = u.host
        val pathQ = u.path.ifBlank { "/v1/push" }
        for (cleanIp in CLEAN_IPS) {
            var rawSock: Socket? = null
            var sslSock: SSLSocket? = null
            try {
                rawSock = Socket()
                rawSock.tcpNoDelay = true
                rawSock.connect(InetSocketAddress(InetAddress.getByName(cleanIp), 443), 2800)
                rawSock.soTimeout = 4500
                val fragSock = object : Socket() {
                    override fun getInputStream() = rawSock.getInputStream()
                    override fun getOutputStream() = FragmentStream(rawSock.getOutputStream())
                    override fun close() = rawSock.close()
                    override fun isConnected() = rawSock.isConnected
                    override fun isClosed() = rawSock.isClosed
                    override fun getInetAddress() = rawSock.inetAddress
                    override fun getPort() = rawSock.port
                    override fun getLocalAddress() = rawSock.localAddress
                    override fun getLocalPort() = rawSock.localPort
                    override fun getRemoteSocketAddress() = rawSock.remoteSocketAddress
                    override fun getLocalSocketAddress() = rawSock.localSocketAddress
                    override fun setSoTimeout(t: Int) { rawSock.soTimeout = t }
                    override fun getSoTimeout() = rawSock.soTimeout
                    override fun setTcpNoDelay(on: Boolean) { rawSock.tcpNoDelay = on }
                    override fun getTcpNoDelay() = rawSock.tcpNoDelay
                }
                val factory = SSLContext.getDefault().socketFactory as SSLSocketFactory
                sslSock = factory.createSocket(fragSock, host, 443, true) as SSLSocket
                val params = sslSock.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                params.applicationProtocols = arrayOf("http/1.1")
                try { params.serverNames = listOf(SNIHostName(host)) } catch (_: Throwable) {}
                sslSock.sslParameters = params
                sslSock.startHandshake()
                val req = "GET $pathQ HTTP/1.1\r\nHost: $host\r\nUser-Agent: KeepConnect/3.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
                sslSock.outputStream.write(req.toByteArray(Charsets.UTF_8))
                sslSock.outputStream.flush()
                val bos = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                val maxRead = MAX_FEED_BYTES + 4096
                var total = 0
                sslSock.inputStream.use { inp ->
                    while (total < maxRead && !Thread.currentThread().isInterrupted) {
                        val r = inp.read(buf, 0, minOf(buf.size, maxRead - total))
                        if (r <= 0) break
                        bos.write(buf, 0, r)
                        total += r
                    }
                }
                val (code, body) = decodeChunkedHttpBytes(bos.toByteArray())
                if (code in 200..299 && body.isNotBlank()) return body
            } catch (_: Throwable) {
            } finally {
                try { sslSock?.close() } catch (_: Throwable) {}
                try { rawSock?.close() } catch (_: Throwable) {}
            }
        }
        return null
    }

    private fun parseMessagesFromJson(raw: String, isFa: Boolean): List<PushMessage> {
        val result = mutableListOf<PushMessage>()
        val nowStr = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date())
        fun parseObj(obj: JSONObject): PushMessage? {
            if (!obj.optBoolean("enabled", true)) return null
            val id = obj.optString("id", "").trim()
            val title = if (isFa) {
                obj.optString("title_fa", "").ifBlank { obj.optString("title", "") }
            } else {
                obj.optString("title", "").ifBlank { obj.optString("title_fa", "") }
            }.trim()
            val body = if (isFa) {
                obj.optString("body_fa", "").ifBlank { obj.optString("body", "") }
            } else {
                obj.optString("body", "").ifBlank { obj.optString("body_fa", "") }
            }.trim()
            if (id.isEmpty() || title.isEmpty() || body.isEmpty()) return null
            val actionUrl = obj.optString("action_url", "").trim().takeIf { it.startsWith("https://", true) }.orEmpty()
            return PushMessage(id = id, title = title, body = body, actionUrl = actionUrl, receivedAt = nowStr)
        }
        try {
            val trimmed = raw.trim()
            if (trimmed.startsWith("[")) {
                val arr = JSONArray(trimmed)
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { parseObj(it)?.let(result::add) }
                }
            } else if (trimmed.startsWith("{")) {
                val root = JSONObject(trimmed)
                val arr = root.optJSONArray("messages")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        arr.optJSONObject(i)?.let { parseObj(it)?.let(result::add) }
                    }
                } else {
                    parseObj(root)?.let(result::add)
                }
            }
        } catch (_: Throwable) {}
        return result
    }

    private fun getSeenIds(context: Context): MutableSet<String> {
        val set = mutableSetOf<String>()
        try {
            val raw = context.applicationContext.getSharedPreferences(PREFS_PUSH, Context.MODE_PRIVATE)
                .getString(KEY_SEEN_IDS, "[]") ?: "[]"
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                arr.optString(i, "").takeIf { it.isNotBlank() }?.let(set::add)
            }
        } catch (_: Throwable) {}
        return set
    }

    private fun saveSeenIds(context: Context, seen: Set<String>) {
        val arr = JSONArray()
        seen.toList().takeLast(60).forEach { arr.put(it) }
        context.applicationContext.getSharedPreferences(PREFS_PUSH, Context.MODE_PRIVATE)
            .edit().putString(KEY_SEEN_IDS, arr.toString()).apply()
    }

    private fun appendHistory(context: Context, msg: PushMessage) {
        try {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_PUSH, Context.MODE_PRIVATE)
            val oldArr = JSONArray(prefs.getString(KEY_HISTORY, "[]") ?: "[]")
            val next = JSONArray()
            next.put(JSONObject().apply {
                put("id", msg.id)
                put("title", msg.title)
                put("body", msg.body)
                put("actionUrl", msg.actionUrl)
                put("receivedAt", msg.receivedAt)
            })
            for (i in 0 until oldArr.length().coerceAtMost(19)) {
                val item = oldArr.optJSONObject(i) ?: continue
                if (item.optString("id") != msg.id) next.put(item)
            }
            prefs.edit().putString(KEY_HISTORY, next.toString()).apply()
        } catch (_: Throwable) {}
    }

    fun checkAndDeliver(context: Context, forceShowLatest: Boolean = false): PushMessage? {
        if (PUSH_MIRRORS.isEmpty()) return null
        ensureChannelCreated(context)
        if (!canPostNotifications(context)) return null
        val now = System.currentTimeMillis()
        val prev = lastPollAttemptMs.get()
        if (!forceShowLatest && (now - prev) < 20_000L) return null
        if (!forceShowLatest && !lastPollAttemptMs.compareAndSet(prev, now)) return null
        if (forceShowLatest) lastPollAttemptMs.set(now)

        val deadlineMs = SystemClock.elapsedRealtime() + 15_000L
        val isTunnelUp = TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive
        var jsonRaw: String? = null
        for (urlStr in PUSH_MIRRORS) {
            if (Thread.currentThread().isInterrupted || SystemClock.elapsedRealtime() >= deadlineMs) break
            jsonRaw = if (isTunnelUp) {
                fetchJsonDirect(urlStr, viaSocks = true)
                    ?: if (SystemClock.elapsedRealtime() < deadlineMs) fetchJsonDirect(urlStr, viaSocks = false) else null
                    ?: if (SystemClock.elapsedRealtime() < deadlineMs) fetchJsonFragmentedCleanIp(urlStr) else null
            } else {
                fetchJsonDirect(urlStr, viaSocks = false)
                    ?: if (SystemClock.elapsedRealtime() < deadlineMs) fetchJsonFragmentedCleanIp(urlStr) else null
            }
            if (!jsonRaw.isNullOrBlank()) break
        }
        if (jsonRaw.isNullOrBlank()) return null

        val msgs = parseMessagesFromJson(jsonRaw, AppTheme.isFa)
        if (msgs.isEmpty()) return null
        synchronized(deliverLock) {
            val seen = getSeenIds(context)
            var seenChanged = false
            var delivered: PushMessage? = null
            for (msg in msgs) {
                if (forceShowLatest || !seen.contains(msg.id)) {
                    seen.add(msg.id)
                    seenChanged = true
                    appendHistory(context, msg)
                    showAndroidPushNotification(context, msg)
                    delivered = msg
                    if (forceShowLatest) break
                }
            }
            if (seenChanged) saveSeenIds(context, seen)
            return delivered
        }
    }


    fun showAndroidPushNotification(context: Context, msg: PushMessage) {
        val ctx = context.applicationContext
        try {
            ensureChannelCreated(ctx)
            val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
            val targetIntent = if (msg.actionUrl.startsWith("https://", true)) {
                Intent(Intent.ACTION_VIEW, Uri.parse(msg.actionUrl)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            } else {
                Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
            val pFlags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            val pending = PendingIntent.getActivity(ctx, (msg.id.hashCode() and 0x7FFF), targetIntent, pFlags)
            val notif = NotificationCompat.Builder(ctx, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_kpc)
                .setContentTitle(msg.title)
                .setContentText(msg.body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(msg.body))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setDefaults(NotificationCompat.DEFAULT_ALL)
                .setAutoCancel(true)
                .setContentIntent(pending)
                .build()
            val notifId = 2000 + (msg.id.hashCode() and 0x7FFF)
            nm.notify(notifId, notif)
            AppLogger.log("PUSH: Delivered notification [${msg.id}] ${msg.title}")
        } catch (e: Throwable) {
            AppLogger.log("PUSH ERROR: ${e.message}")
        }
    }
}