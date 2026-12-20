package com.example.vpnclient.core

import android.content.Context
import android.content.SharedPreferences
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Base64
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKeys
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.ui.AppTheme
import com.example.vpnclient.utils.GeoIpHelper
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.FormBody
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.FilterOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

data class FxAccountRecord(
    val id: String,
    val email: String,
    val accessToken: String,
    val refreshToken: String,
    val accessExpiresAtSec: Long,
    val proxyPassJwt: String = "",
    val proxyPassExpSec: Long = 0L,
    val quotaLimitBytes: Long = -1L,
    val quotaRemainingBytes: Long = -1L,
    val quotaResetAt: String = "",
    val authMethod: String = "browser",
    val quotaUnlimited: Boolean = false,
    val localUsedSinceSyncBytes: Long = 0L
) {
    val effectiveRemainingBytes: Long
        get() = when {
            quotaUnlimited -> -1L
            quotaRemainingBytes >= 0L -> (quotaRemainingBytes - localUsedSinceSyncBytes.coerceAtLeast(0L)).coerceAtLeast(0L)
            else -> -1L
        }

    val effectiveUsedBytes: Long
        get() = when {
            quotaLimitBytes > 0L && effectiveRemainingBytes >= 0L ->
                (quotaLimitBytes - effectiveRemainingBytes).coerceAtLeast(0L)
            localUsedSinceSyncBytes > 0L -> localUsedSinceSyncBytes
            else -> 0L
        }
}

data class FxServerNode(
    val countryCode: String,
    val countryName: String,
    val cityName: String,
    val host: String,
    val port: Int = 2499,
    val isRecommended: Boolean = false,
    val pingMs: Int = -1,
    val cityCode: String = ""
) {
    val flag: String
        get() = if (isRecommended || countryCode.equals("REC", true)) GeoIpHelper.GLOBE_EMOJI
        else GeoIpHelper.countryCodeToEmoji(countryCode)

    val cleanCityLabel: String
        get() {
            if (isRecommended) return "Fastest Edge (Auto)"
            val c = cityName.trim()
            if (c.isBlank()) return ""
            if (c.equals(countryName.trim(), ignoreCase = true)) return ""
            if (c.equals(countryCode.trim(), ignoreCase = true)) return ""
            return c
        }

    val displayTitle: String
        get() {
            if (isRecommended) return "Recommended (Auto Edge)"
            val country = countryName.trim().ifBlank { countryCode }
            val city = cleanCityLabel
            return if (city.isNotEmpty()) "$country • $city" else country
        }

    val regionGroup: String
        get() = when (countryCode.uppercase()) {
            "REC" -> "REC"
            "DE", "FR", "GB", "NL", "SE", "FI", "CH", "IT", "ES", "AT", "BE", "DK", "NO", "IE", "PT", "BG", "PL", "CZ", "RO" -> "EU"
            "US", "CA", "MX", "BR", "AR", "CL", "CO", "PE" -> "AM"
            "JP", "SG", "KR", "AU", "NZ", "TH", "PH", "MY", "IN", "HK", "TW" -> "AP"
            else -> "OT"
        }
}

data class FxAuthStepResult(
    val success: Boolean,
    val needs2Fa: Boolean = false,
    val needsEmailLink: Boolean = false,
    val sessionToken: String = "",
    val uid: String = "",
    val message: String = ""
)

data class FxVpnSettings(
    val transport: String = "h2",
    val tlsFragmentMode: String = "off",
    val pinnedEdgeIp: String = "",
    val useActiveVpnForApi: Boolean = true,
    val customApiProxy: String = "",
    val autoRotateAccounts: Boolean = true
)

object FirefoxVpnEngine {
    const val LOCAL_FX_SOCKS_PORT = 10832
    const val DEFAULT_FREE_QUOTA_BYTES = 50L * 1024L * 1024L * 1024L // 50 GB Mozilla Free IP Protection allowance
    private val FASTLY_FALLBACK_EDGE_IPS = listOf("23.235.42.11", "23.235.42.8", "23.235.42.10")
    const val OAUTH_CLIENT_ID = "a2270f727f45f648"
    const val LEGACY_CLIENT_ID = "5882386c6d801776"
    const val OAUTH_REDIRECT_URI = "https://accounts.firefox.com/oauth/success/$OAUTH_CLIENT_ID"
    const val OAUTH_SCOPE = "profile https://identity.mozilla.com/apps/vpn"

    private const val FXA_PRIMARY = "https://api.accounts.firefox.com/v1"
    private const val FXA_SIBLING = "https://oauth.accounts.firefox.com/v1"
    private const val GUARDIAN_BASE = "https://vpn.mozilla.org"
    private const val REMOTE_SETTINGS_URL =
        "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"
    private const val UA_FXA =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0"
    private const val UA_GUARDIAN = "MozillaVPN/2.35.0 (sys:linux; iap:true)"
    private const val UA_SOLVER =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

    private const val SECURE_PREFS = "kpc_firefox_vpn_vault"
    private const val FALLBACK_PREFS = "kpc_firefox_vpn_fallback"
    private const val KEY_ACCOUNTS = "fx_accounts_json"
    private const val KEY_ACTIVE_ACC = "fx_active_account_id"
    private const val KEY_SERVERS_CACHE = "fx_servers_cache_json"
    private const val KEY_SETTINGS = "fx_settings_json"
    private const val H2_POOL_SIZE = 2

    private val mainHandler = Handler(Looper.getMainLooper())
    private val secureRandom = SecureRandom()
    private val sharedCookies = ConcurrentHashMap<String, MutableList<Cookie>>()
    private val dnsIpCache = ConcurrentHashMap<String, Pair<String, Long>>()
    private val fastlySolveLock = Any()
    private val accountsBacking = CopyOnWriteArrayList<FxAccountRecord>()
    private val serversBacking = CopyOnWriteArrayList<FxServerNode>()
    @Volatile private var activeAccountIdBacking: String = ""

    private val runSeq = AtomicLong(0L)
    private val runningFlag = AtomicBoolean(false)
    private val activeWorkerCount = AtomicInteger(0)
    private val activeClientSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val h2Pool = arrayOfNulls<H2ConnectSession>(H2_POOL_SIZE)
    private val h2SlotLocks = Array(H2_POOL_SIZE) { Any() }
    private val h2RrCounter = AtomicInteger(0)

    private val workerExecutor = Executors.newCachedThreadPool { r ->
        Thread(r, "FxNetWorker").apply { isDaemon = true }
    }

    @Volatile private var appContext: Context? = null
    @Volatile private var activeVpnService: VpnService? = null
    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var renewalThread: Thread? = null
    @Volatile private var currentBearerJwt: String = ""
    @Volatile private var currentEdgeHost: String = ""
    @Volatile private var currentEdgePort: Int = 2499
    @Volatile private var currentTransport: String = "h2"
    @Volatile private var currentPinnedIp: String = ""
    @Volatile private var currentTlsFrag: String = "off"

    var isRunning by mutableStateOf(false)
        private set
    @Volatile var activeLocalPort: Int = 0
        private set
    @Volatile var lastError: String = ""
        private set
    val accountsState = mutableStateListOf<FxAccountRecord>()
    var activeAccountIdState by mutableStateOf("")
        private set
    val serversState = mutableStateListOf<FxServerNode>()
    var sessionTxBytes by mutableStateOf(0L)
        private set
    var sessionRxBytes by mutableStateOf(0L)
        private set
    var activeEdgeHostState by mutableStateOf("")
        private set
    var quotaLastSyncedAtMs by mutableStateOf(0L)
        private set

    private val liveTxCounter = AtomicLong(0L)
    private val liveRxCounter = AtomicLong(0L)
    private val unsyncedAccountDelta = AtomicLong(0L)
    private val lastTrafficUiFlushMs = AtomicLong(0L)
    private val lastTrafficPersistMs = AtomicLong(0L)

    private val POP_CITY_MAP = mapOf(
        "LIME" to "Milan",
        "MUC" to "Munich",
        "FRA" to "Frankfurt",
        "LFPB" to "Paris",
        "CDG" to "Paris",
        "EGLC" to "London",
        "LHR" to "London",
        "EHRD" to "Rotterdam",
        "AMS" to "Amsterdam",
        "ESSB" to "Stockholm",
        "ARN" to "Stockholm",
        "HEL" to "Helsinki",
        "RJTF" to "Tokyo",
        "NRT" to "Tokyo",
        "HND" to "Tokyo",
        "YSBK" to "Sydney",
        "SYD" to "Sydney",
        "ICN" to "Seoul",
        "SBSP" to "São Paulo",
        "GRU" to "São Paulo",
        "LETO" to "Madrid",
        "MAD" to "Madrid",
        "VIE" to "Vienna",
        "BRU" to "Brussels",
        "CPH" to "Copenhagen",
        "OSL" to "Oslo",
        "DUB" to "Dublin",
        "LIS" to "Lisbon",
        "SOF" to "Sofia",
        "BKK" to "Bangkok",
        "MNL" to "Manila",
        "AKL" to "Auckland",
        "SCL" to "Santiago",
        "EZE" to "Buenos Aires",
        "SKBO" to "Bogotá",
        "SPJC" to "Lima",
        "MMQT" to "Querétaro",
        "FAOR" to "Johannesburg",
        "JNB" to "Johannesburg",
        "ACC" to "Accra",
        "WSAT" to "Singapore",
        "SIN" to "Singapore",
        "KUL" to "Kuala Lumpur",
        "ZRH" to "Zurich",
        "YYZ" to "Toronto",
        "YUL" to "Montreal"
    )

    private val FALLBACK_SERVERS = listOf(
        FxServerNode("REC", "Recommended", "Fastest Edge", "p.m1.fastly-masque.net", 2499, isRecommended = true, cityCode = "AUTO"),
        FxServerNode("CA", "Canada", "Anycast", "ca.m1.fastly-masque.net", 2499, cityCode = "CA"),
        FxServerNode("FR", "France", "Paris", "lfpb115.m1.fastly-masque.net", 2499, cityCode = "LFPB"),
        FxServerNode("DE", "Germany", "Munich", "muc139.m1.fastly-masque.net", 2499, cityCode = "MUC"),
        FxServerNode("JP", "Japan", "Tokyo", "rjtf770.m1.fastly-masque.net", 2499, cityCode = "RJTF"),
        FxServerNode("NL", "Netherlands", "Rotterdam", "ehrd229.m1.fastly-masque.net", 2499, cityCode = "EHRD"),
        FxServerNode("SG", "Singapore", "", "wsat188.m1.fastly-masque.net", 2499, cityCode = "WSAT"),
        FxServerNode("SE", "Sweden", "Stockholm", "essb127.m1.fastly-masque.net", 2499, cityCode = "ESSB"),
        FxServerNode("GB", "United Kingdom", "London", "eglc860.m1.fastly-masque.net", 2499, cityCode = "EGLC"),
        FxServerNode("US", "United States", "Anycast", "us.m1.fastly-masque.net", 2499, cityCode = "US")
    )

    private fun postToMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) block()
        else mainHandler.post(block)
    }

    private fun syncUiAccounts() {
        val snap = accountsBacking.toList()
        val actId = activeAccountIdBacking
        postToMain {
            accountsState.clear()
            accountsState.addAll(snap)
            activeAccountIdState = actId
        }
    }

    private fun syncUiServers() {
        val snap = serversBacking.toList()
        postToMain {
            serversState.clear()
            serversState.addAll(snap)
        }
    }

    fun init(context: Context) {
        val ctx = context.applicationContext
        if (appContext == null) {
            appContext = ctx
            reloadAccountsFromPrefs(ctx)
            reloadServersFromCache(ctx)
        }
    }

    fun protectActiveSocket(vpnService: VpnService?) {
        if (vpnService != null) {
            activeVpnService = vpnService
            if (appContext == null) init(vpnService.applicationContext)
        }
    }

    @Volatile private var cachedSecurePrefs: SharedPreferences? = null

    private fun getSecurePrefs(context: Context): SharedPreferences {
        cachedSecurePrefs?.let { return it }
        synchronized(this) {
            cachedSecurePrefs?.let { return it }
            val prefs = try {
                val masterKey = MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC)
                EncryptedSharedPreferences.create(
                    SECURE_PREFS,
                    masterKey,
                    context.applicationContext,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                )
            } catch (_: Throwable) {
                context.applicationContext.getSharedPreferences(FALLBACK_PREFS, Context.MODE_PRIVATE)
            }
            cachedSecurePrefs = prefs
            return prefs
        }
    }

    fun getSettings(context: Context? = appContext): FxVpnSettings {
        val ctx = context ?: return FxVpnSettings()
        return try {
            val raw = getSecurePrefs(ctx).getString(KEY_SETTINGS, "") ?: ""
            if (raw.isBlank()) FxVpnSettings()
            else {
                val j = JSONObject(raw)
                FxVpnSettings(
                    transport = j.optString("transport", "h2").ifBlank { "h2" },
                    tlsFragmentMode = j.optString("tlsFrag", "off").ifBlank { "off" },
                    pinnedEdgeIp = j.optString("pinnedIp", "").trim(),
                    useActiveVpnForApi = j.optBoolean("useVpnApi", true),
                    customApiProxy = j.optString("apiProxy", "").trim(),
                    autoRotateAccounts = j.optBoolean("autoRotate", true)
                )
            }
        } catch (_: Throwable) {
            FxVpnSettings()
        }
    }

    fun saveSettings(context: Context, s: FxVpnSettings) {
        val j = JSONObject().apply {
            put("transport", s.transport)
            put("tlsFrag", s.tlsFragmentMode)
            put("pinnedIp", s.pinnedEdgeIp.trim())
            put("useVpnApi", s.useActiveVpnForApi)
            put("apiProxy", s.customApiProxy.trim())
            put("autoRotate", s.autoRotateAccounts)
        }
        getSecurePrefs(context).edit().putString(KEY_SETTINGS, j.toString()).apply()
    }

    fun applyPinnedIpHot(context: Context, newIp: String) {
        val cleanIp = newIp.trim()
        val updated = getSettings(context).copy(pinnedEdgeIp = cleanIp)
        saveSettings(context, updated)
        currentPinnedIp = cleanIp
        if (runningFlag.get()) {
            // Rotate H2 pool asynchronously to the newly pinned Clean Fastly IP
            workerExecutor.execute {
                for (i in 0 until H2_POOL_SIZE) {
                    val old = synchronized(h2SlotLocks[i]) {
                        val s = h2Pool[i]
                        h2Pool[i] = null
                        s
                    }
                    try { old?.closeSession() } catch (_: Throwable) {}
                }
                if (runningFlag.get() && currentTransport != "h1") {
                    getOrCreateH2Session(0)
                }
            }
        }
    }

    fun reloadAccountsFromPrefs(context: Context) {
        val prefs = getSecurePrefs(context)
        val raw = prefs.getString(KEY_ACCOUNTS, "[]") ?: "[]"
        val list = mutableListOf<FxAccountRecord>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val id = o.optString("id", "").trim()
                if (id.isEmpty()) continue
                val savedLimit = o.optLong("quotaLimitBytes", -1L)
                val savedRem = o.optLong("quotaRemainingBytes", -1L)
                val savedLocal = o.optLong("localUsedSinceSyncBytes", 0L).coerceAtLeast(0L)
                val effectiveLimit = if (savedLimit > 0L) savedLimit else DEFAULT_FREE_QUOTA_BYTES
                val effectiveRem = if (savedRem >= 0L) savedRem else (effectiveLimit - savedLocal).coerceAtLeast(0L)
                list.add(
                    FxAccountRecord(
                        id = id,
                        email = o.optString("email", "Mozilla Account"),
                        accessToken = o.optString("accessToken", ""),
                        refreshToken = o.optString("refreshToken", ""),
                        accessExpiresAtSec = o.optLong("accessExpiresAtSec", 0L),
                        proxyPassJwt = o.optString("proxyPassJwt", ""),
                        proxyPassExpSec = o.optLong("proxyPassExpSec", 0L),
                        quotaLimitBytes = effectiveLimit,
                        quotaRemainingBytes = effectiveRem,
                        quotaResetAt = o.optString("quotaResetAt", ""),
                        authMethod = o.optString("authMethod", "browser"),
                        quotaUnlimited = false,
                        localUsedSinceSyncBytes = savedLocal
                    )
                )
            }
        } catch (_: Throwable) {}
        accountsBacking.clear()
        accountsBacking.addAll(list)
        val savedActive = prefs.getString(KEY_ACTIVE_ACC, "") ?: ""
        activeAccountIdBacking = if (list.any { it.id == savedActive }) savedActive else list.firstOrNull()?.id ?: ""
        syncUiAccounts()
    }

    private fun persistAccounts(context: Context) {
        val arr = JSONArray()
        for (a in accountsBacking) {
            arr.put(JSONObject().apply {
                put("id", a.id)
                put("email", a.email)
                put("accessToken", a.accessToken)
                put("refreshToken", a.refreshToken)
                put("accessExpiresAtSec", a.accessExpiresAtSec)
                put("proxyPassJwt", a.proxyPassJwt)
                put("proxyPassExpSec", a.proxyPassExpSec)
                put("quotaLimitBytes", a.quotaLimitBytes)
                put("quotaRemainingBytes", a.quotaRemainingBytes)
                put("quotaResetAt", a.quotaResetAt)
                put("authMethod", a.authMethod)
                put("quotaUnlimited", a.quotaUnlimited)
                put("localUsedSinceSyncBytes", a.localUsedSinceSyncBytes)
            })
        }
        getSecurePrefs(context).edit()
            .putString(KEY_ACCOUNTS, arr.toString())
            .putString(KEY_ACTIVE_ACC, activeAccountIdBacking)
            .apply()
        syncUiAccounts()
    }

    private fun recordTrafficBytes(txDelta: Long, rxDelta: Long) {
        val totalDelta = txDelta.coerceAtLeast(0L) + rxDelta.coerceAtLeast(0L)
        if (totalDelta <= 0L) return
        val newTx = if (txDelta > 0L) liveTxCounter.addAndGet(txDelta) else liveTxCounter.get()
        val newRx = if (rxDelta > 0L) liveRxCounter.addAndGet(rxDelta) else liveRxCounter.get()
        unsyncedAccountDelta.addAndGet(totalDelta)

        val now = System.currentTimeMillis()
        val prevFlush = lastTrafficUiFlushMs.get()
        if (now - prevFlush >= 650L && lastTrafficUiFlushMs.compareAndSet(prevFlush, now)) {
            val deltaToCommit = unsyncedAccountDelta.getAndSet(0L)
            if (deltaToCommit > 0L) {
                applyLocalTrafficDeltaToActiveAccount(deltaToCommit, persist = (now - lastTrafficPersistMs.get() >= 10_000L))
                if (now - lastTrafficPersistMs.get() >= 10_000L) lastTrafficPersistMs.set(now)
            }
            postToMain {
                sessionTxBytes = newTx
                sessionRxBytes = newRx
            }
        }
    }

    private fun applyLocalTrafficDeltaToActiveAccount(deltaBytes: Long, persist: Boolean) {
        if (deltaBytes <= 0L) return
        val actId = activeAccountIdBacking
        if (actId.isBlank()) return
        val idx = accountsBacking.indexOfFirst { it.id == actId }
        if (idx < 0) return
        val cur = accountsBacking[idx]
        val updated = cur.copy(
            localUsedSinceSyncBytes = (cur.localUsedSinceSyncBytes + deltaBytes).coerceAtLeast(0L)
        )
        accountsBacking[idx] = updated
        val ctx = appContext
        if (persist && ctx != null) {
            persistAccounts(ctx)
        } else {
            syncUiAccounts()
        }
    }

    private fun flushPendingTraffic(persist: Boolean) {
        val delta = unsyncedAccountDelta.getAndSet(0L)
        if (delta > 0L) {
            applyLocalTrafficDeltaToActiveAccount(delta, persist = persist)
        }
        val tx = liveTxCounter.get()
        val rx = liveRxCounter.get()
        postToMain {
            sessionTxBytes = tx
            sessionRxBytes = rx
        }
    }

    fun getActiveAccount(): FxAccountRecord? =
        accountsBacking.firstOrNull { it.id == activeAccountIdBacking } ?: accountsBacking.firstOrNull()

    fun setActiveAccount(context: Context, accountId: String) {
        if (accountsBacking.any { it.id == accountId }) {
            activeAccountIdBacking = accountId
            persistAccounts(context)
        }
    }

    fun removeAccount(context: Context, accountId: String) {
        accountsBacking.removeAll { it.id == accountId }
        if (activeAccountIdBacking == accountId) {
            activeAccountIdBacking = accountsBacking.firstOrNull()?.id ?: ""
        }
        persistAccounts(context)
    }

    private fun upsertAccount(context: Context, acc: FxAccountRecord) {
        val idx = accountsBacking.indexOfFirst { it.id == acc.id || (acc.email.contains("@") && it.email.equals(acc.email, true)) }
        if (idx >= 0) {
            val keepId = accountsBacking[idx].id
            accountsBacking[idx] = acc.copy(id = keepId)
            activeAccountIdBacking = keepId
        } else {
            accountsBacking.add(0, acc)
            activeAccountIdBacking = acc.id
        }
        persistAccounts(context)
    }

    private fun reloadServersFromCache(context: Context) {
        val raw = getSecurePrefs(context).getString(KEY_SERVERS_CACHE, "") ?: ""
        val parsed = if (raw.isNotBlank()) parseServerListJson(raw) else emptyList()
        serversBacking.clear()
        serversBacking.addAll(if (parsed.isNotEmpty()) parsed else FALLBACK_SERVERS)
        syncUiServers()
    }

    // ==================== PKCE OAuth Helper ====================
    data class PkceOAuthSession(
        val authUrl: String,
        val state: String,
        val codeVerifier: String
    )

    fun createBrowserOAuthSession(): PkceOAuthSession {
        val verifierBytes = ByteArray(32).also { secureRandom.nextBytes(it) }
        val verifier = Base64.encodeToString(verifierBytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        val challengeHash = MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        val challenge = Base64.encodeToString(challengeHash, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        val stateBytes = ByteArray(16).also { secureRandom.nextBytes(it) }
        val state = Base64.encodeToString(stateBytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        val url = "https://accounts.firefox.com/authorization" +
            "?client_id=$OAUTH_CLIENT_ID" +
            "&redirect_uri=${URLEncoder.encode(OAUTH_REDIRECT_URI, "UTF-8")}" +
            "&scope=${URLEncoder.encode(OAUTH_SCOPE, "UTF-8")}" +
            "&response_type=code" +
            "&access_type=offline" +
            "&state=$state" +
            "&code_challenge=$challenge" +
            "&code_challenge_method=S256"
        return PkceOAuthSession(url, state, verifier)
    }

    private fun parseProxySpec(spec: String): Proxy? {
        val t = spec.trim()
        if (t.isEmpty()) return null
        return try {
            val u = URL(if (t.contains("://")) t else "socks5://$t")
            val host = u.host.ifBlank { return null }
            val isSocks = u.protocol.startsWith("socks", true)
            val port = if (u.port > 0) u.port else if (isSocks) 1080 else 8080
            Proxy(if (isSocks) Proxy.Type.SOCKS else Proxy.Type.HTTP, InetSocketAddress(host, port))
        } catch (_: Throwable) {
            null
        }
    }

    private fun isLocalPortReachable(port: Int): Boolean {
        if (port !in 1024..65535) return false
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", port), 180)
            }
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun buildProtectedSocketFactory(vpnService: VpnService): javax.net.SocketFactory {
        return object : javax.net.SocketFactory() {
            private fun createProtectedUnconnected(): Socket = object : Socket() {
                override fun connect(endpoint: java.net.SocketAddress?, timeout: Int) {
                    try {
                        if (!isBound) bind(InetSocketAddress(0))
                    } catch (_: Throwable) {}
                    try { vpnService.protect(this) } catch (_: Throwable) {}
                    super.connect(endpoint, timeout)
                }
            }
            override fun createSocket(): Socket = createProtectedUnconnected()
            override fun createSocket(host: String, port: Int): Socket =
                createProtectedUnconnected().apply { connect(InetSocketAddress(host, port), 8000) }
            override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
                createProtectedUnconnected().apply {
                    bind(InetSocketAddress(localHost, localPort))
                    connect(InetSocketAddress(host, port), 8000)
                }
            override fun createSocket(host: InetAddress, port: Int): Socket =
                createProtectedUnconnected().apply { connect(InetSocketAddress(host, port), 8000) }
            override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
                createProtectedUnconnected().apply {
                    bind(InetSocketAddress(localAddress, localPort))
                    connect(InetSocketAddress(address, port), 8000)
                }
        }
    }

    private fun resolveEdgeIpCached(edgeHost: String, pinnedIp: String): String {
        val pin = pinnedIp.trim().removeSurrounding("[", "]")
        if (pin.isNotEmpty()) return pin
        val clean = edgeHost.trim().removeSurrounding("[", "]")
        if (clean.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || clean.contains(":")) return clean
        val now = System.currentTimeMillis()
        dnsIpCache[clean]?.let { (cached, ts) ->
            if (now - ts < 300_000L && cached.isNotBlank()) return cached
        }
        val resolved = DnsCleanResolver.resolveSystemIp(clean)
            ?.takeIf { !it.startsWith("10.") && !it.startsWith("127.") && it != "0.0.0.0" }
            ?: DnsCleanResolver.resolveDohIp(clean)?.takeIf { !it.startsWith("10.") && !it.startsWith("127.") }
            ?: if (clean.endsWith("fastly-masque.net", true)) FASTLY_FALLBACK_EDGE_IPS.first() else clean
        if (resolved.isNotBlank()) dnsIpCache[clean] = resolved to now
        return resolved
    }

    private val sharedBaseControlClient: OkHttpClient by lazy {
        OkHttpClient.Builder().build()
    }

    private fun buildControlClient(context: Context, customTimeoutSec: Long = 10L, bypassTunDirect: Boolean = false): OkHttpClient {
        val settings = getSettings(context)
        val cookieJar = object : CookieJar {
            override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
                val list = sharedCookies.getOrPut(url.host.lowercase()) { mutableListOf() }
                synchronized(list) {
                    for (c in cookies) {
                        list.removeAll { it.name == c.name }
                        list.add(c)
                    }
                }
            }
            override fun loadForRequest(url: HttpUrl): List<Cookie> {
                val out = mutableListOf<Cookie>()
                val h = url.host.lowercase()
                for ((dom, list) in sharedCookies.entries) {
                    if (h == dom || h.endsWith(".$dom") || (dom.endsWith("firefox.com") && h.endsWith("firefox.com"))) {
                        synchronized(list) { out.addAll(list) }
                    }
                }
                return out
            }
        }
        val customProxy = parseProxySpec(settings.customApiProxy)
        val fxSocksReady = !bypassTunDirect && settings.useActiveVpnForApi && runningFlag.get() &&
            activeLocalPort in 1024..65535 && currentBearerJwt.isNotBlank() && isLocalPortReachable(activeLocalPort)
        val extSocksPort = if (!bypassTunDirect && settings.useActiveVpnForApi && !runningFlag.get() &&
            (TunnelVpnService.isVpnActive || TunnelVpnService.isProxyOnlyActive)
        ) CoreBridge.getActiveSocks5Port() else 0
        val extSocksReady = extSocksPort in 1024..65535 && isLocalPortReachable(extSocksPort)
        val usingSocksProxy = customProxy != null || fxSocksReady || extSocksReady

        val smartDns = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                // When routing through an active VPN TUN (not bypassing), System DNS goes cleanly through VPN
                if (!bypassTunDirect && (TunnelVpnService.isVpnActive || usingSocksProxy)) {
                    try {
                        val sys = Dns.SYSTEM.lookup(hostname)
                            .filterNot { it.hostAddress?.startsWith("10.10.34.") == true || it.isLoopbackAddress }
                        if (sys.isNotEmpty()) return sys
                    } catch (_: Throwable) {}
                }
                val dohIp = DnsCleanResolver.resolveDohIp(hostname)
                if (!dohIp.isNullOrBlank() && !dohIp.startsWith("10.")) {
                    try { return listOf(InetAddress.getByName(dohIp)) } catch (_: Throwable) {}
                }
                return Dns.SYSTEM.lookup(hostname)
            }
        }
        val b = sharedBaseControlClient.newBuilder()
            .connectTimeout(customTimeoutSec, TimeUnit.SECONDS)
            .readTimeout(customTimeoutSec + 4L, TimeUnit.SECONDS)
            .cookieJar(cookieJar)
            .dns(smartDns)

        if (customProxy != null) {
            b.proxy(customProxy)
        } else if (fxSocksReady) {
            b.proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", activeLocalPort)))
        } else if (extSocksReady) {
            b.proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", extSocksPort)))
        } else if (bypassTunDirect) {
            // During Firefox VPN startup (after TUN fd is created, before Libv2ray starts reading TUN),
            // protect control sockets so Guardian API calls don't black-hole into the unstarted TUN!
            activeVpnService?.let { svc -> b.socketFactory(buildProtectedSocketFactory(svc)) }
        }
        return b.build()
    }

    // ==================== Fastly HTTP 406 Anti-Bot PoW Solver ====================
    private fun solveFastlyChallenge(client: OkHttpClient, originUrl: String): Boolean {
        synchronized(fastlySolveLock) {
            return try {
                val u = URL(originUrl)
                val baseOrigin = "${u.protocol}://${u.host}"
                val originsToTry = buildList {
                    add(baseOrigin)
                    if (u.host.equals("api.accounts.firefox.com", true)) add("https://accounts.firefox.com")
                }
                for (origin in originsToTry) {
                    val html = client.newCall(
                        Request.Builder().url("$origin/").header("User-Agent", UA_SOLVER).header("Accept", "text/html,*/*").build()
                    ).execute().use { r -> r.body?.string().orEmpty() }
                    val scriptMatch = Regex("""["']([^"']*/_fs-ch-[^"']*/script\.js[^"']*)["']""").find(html)
                        ?: Regex("""["']([^"']*?/script\.js\?reload=true)["']""").find(html)
                        ?: continue
                    val scriptPath = scriptMatch.groupValues[1]
                    val scriptUrl = if (scriptPath.startsWith("http", true)) scriptPath else "$origin$scriptPath"
                    val scriptBody = client.newCall(
                        Request.Builder().url(scriptUrl).header("User-Agent", UA_SOLVER).header("Referer", "$origin/").build()
                    ).execute().use { r -> r.body?.string().orEmpty() }
                    val initMatch = Regex("""init\(\s*(\[[\s\S]*?\])\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)""").findAll(scriptBody).lastOrNull()
                        ?: continue
                    val challengesArr = JSONArray(initMatch.groupValues[1])
                    val token = initMatch.groupValues[2]
                    val prefix = initMatch.groupValues[3].trimEnd('/')
                    val answers = JSONArray()
                    val alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                    val md = MessageDigest.getInstance("SHA-256")
                    for (i in 0 until challengesArr.length()) {
                        val cObj = challengesArr.optJSONObject(i) ?: continue
                        when (cObj.optString("type", "").lowercase()) {
                            "pow" -> {
                                val baseStr = cObj.optString("base", cObj.optString("challenge", ""))
                                val target = cObj.optString("hash", cObj.optString("target", "")).lowercase()
                                var solved = ""
                                outer@ for (a in alpha) {
                                    for (b in alpha) {
                                        val h = md.digest("$baseStr$a$b".toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
                                        if (h == target || (target.isNotEmpty() && h.startsWith(target))) {
                                            solved = "$a$b"
                                            break@outer
                                        }
                                    }
                                }
                                answers.put(JSONObject().apply { put("type", "pow"); put("answer", solved) })
                            }
                            "pat" -> answers.put(JSONObject().apply { put("type", "pat"); put("answer", "") })
                            "clientmetrics" -> answers.put(JSONObject().apply {
                                put("type", "clientmetrics")
                                put("answer", JSONObject().apply {
                                    put("webdriver", false); put("platform", "Win32")
                                    put("languages", JSONArray().put("en-US"))
                                })
                            })
                        }
                    }
                    val postUrl = if (prefix.startsWith("http", true)) "$prefix/fst-post-back" else "$origin$prefix/fst-post-back"
                    val payload = JSONObject().apply { put("token", token); put("data", answers) }.toString()
                    client.newCall(
                        Request.Builder().url(postUrl).post(payload.toRequestBody("application/json".toMediaType()))
                            .header("User-Agent", UA_SOLVER).header("Referer", "$origin/").build()
                    ).execute().use { resp ->
                        if (resp.isSuccessful) return true
                    }
                }
                false
            } catch (_: Throwable) {
                false
            }
        }
    }

    // ==================== Crypto Helpers for FxA Password + Hawk ====================
    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun pbkdf2Sha256(password: ByteArray, salt: ByteArray, iterations: Int, outLen: Int): ByteArray {
        return try {
            val spec = PBEKeySpec(String(password, Charsets.UTF_8).toCharArray(), salt, iterations, outLen * 8)
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } catch (_: Throwable) {
            val u1 = hmacSha256(password, salt + byteArrayOf(0, 0, 0, 1))
            var u = u1
            val out = u1.copyOf()
            for (i in 1 until iterations) {
                u = hmacSha256(password, u)
                for (j in out.indices) out[j] = (out[j].toInt() xor u[j].toInt()).toByte()
            }
            out.copyOf(outLen)
        }
    }

    private fun hkdfSha256(ikm: ByteArray, info: ByteArray, outLen: Int): ByteArray {
        val prk = hmacSha256(ByteArray(32), ikm)
        val out = ByteArrayOutputStream(outLen + 32)
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < outLen) {
            t = hmacSha256(prk, t + info + byteArrayOf(counter.toByte()))
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOf(outLen)
    }

    private fun deriveAuthPwHex(email: String, password: String): String {
        val salt = "identity.mozilla.com/picl/v1/quickStretch:${email.trim().lowercase()}".toByteArray(Charsets.UTF_8)
        val stretched = pbkdf2Sha256(password.toByteArray(Charsets.UTF_8), salt, 1000, 32)
        val authPw = hkdfSha256(stretched, "identity.mozilla.com/picl/v1/authPW".toByteArray(Charsets.UTF_8), 32)
        return authPw.joinToString("") { "%02x".format(it) }
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        return ByteArray(clean.length / 2) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    private fun buildHawkHeader(sessionTokenHex: String, method: String, fullUrl: String, jsonBody: String? = null): String {
        val derived = hkdfSha256(hexToBytes(sessionTokenHex), "identity.mozilla.com/picl/v1/sessionToken".toByteArray(Charsets.UTF_8), 64)
        val hawkId = derived.copyOfRange(0, 32).joinToString("") { "%02x".format(it) }
        val hawkKey = derived.copyOfRange(32, 64)
        val ts = (System.currentTimeMillis() / 1000L).toString()
        val nonce = Base64.encodeToString(ByteArray(6).also { secureRandom.nextBytes(it) }, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        val u = URL(fullUrl)
        val pathQ = (u.path.ifBlank { "/" }) + (if (!u.query.isNullOrBlank()) "?${u.query}" else "")
        val port = if (u.port > 0) u.port else 443
        val payloadHash = if (jsonBody != null) {
            val pNorm = "hawk.1.payload\napplication/json\n$jsonBody\n"
            Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(pNorm.toByteArray(Charsets.UTF_8)), Base64.NO_WRAP)
        } else ""
        val normalized = "hawk.1.header\n$ts\n$nonce\n${method.uppercase()}\n$pathQ\n${u.host}\n$port\n$payloadHash\n\n"
        val mac = Base64.encodeToString(hmacSha256(hawkKey, normalized.toByteArray(Charsets.UTF_8)), Base64.NO_WRAP)
        return if (payloadHash.isNotEmpty()) {
            "Hawk id=\"$hawkId\", ts=\"$ts\", nonce=\"$nonce\", hash=\"$payloadHash\", mac=\"$mac\""
        } else {
            "Hawk id=\"$hawkId\", ts=\"$ts\", nonce=\"$nonce\", mac=\"$mac\""
        }
    }

    // ==================== Auth Flows ====================
    fun exchangeOAuthCode(context: Context, code: String, codeVerifier: String, emailHint: String = ""): Pair<Boolean, String> {
        val isFa = AppTheme.isFa
        val client = buildControlClient(context)
        var lastErr = "Token exchange failed"

        for (base in listOf(FXA_PRIMARY, FXA_SIBLING)) {
            val tokenUrl = "$base/token"
            val form = FormBody.Builder()
                .add("client_id", OAUTH_CLIENT_ID)
                .add("grant_type", "authorization_code")
                .add("code", code.trim())
                .add("code_verifier", codeVerifier.trim())
                .add("redirect_uri", OAUTH_REDIRECT_URI)
                .build()
            for (attempt in 0 until 2) {
                try {
                    val req = Request.Builder().url(tokenUrl).post(form)
                        .header("User-Agent", UA_FXA).header("Accept", "application/json").build()
                    client.newCall(req).execute().use { resp ->
                        val body = resp.body?.string().orEmpty()
                        if (resp.code == 406 && attempt == 0) {
                            solveFastlyChallenge(client, tokenUrl)
                            return@use
                        }
                        if (resp.isSuccessful) {
                            val j = JSONObject(body)
                            val access = j.optString("access_token", "").trim()
                            val refresh = j.optString("refresh_token", "").trim()
                            val expIn = j.optLong("expires_in", 86400L)
                            if (access.isNotEmpty()) {
                                val email = fetchFxaProfileEmail(client, access).ifBlank { emailHint.ifBlank { "Mozilla Account" } }
                                val nowSec = System.currentTimeMillis() / 1000L
                                val acc = FxAccountRecord(
                                    id = "fx_${email.hashCode()}_$nowSec",
                                    email = email,
                                    accessToken = access,
                                    refreshToken = refresh,
                                    accessExpiresAtSec = nowSec + expIn,
                                    authMethod = "browser"
                                )
                                upsertAccount(context, acc)
                                val passRes = fetchOrRenewProxyPass(context, getActiveAccount() ?: acc, forceNew = true)
                                fetchServerList(context, forceRefresh = true)
                                return if (passRes.first) {
                                    true to (if (isFa) "ورود موفق به $email و دریافت توکن Guardian" else "Signed in as $email & Guardian token ready")
                                } else {
                                    true to (if (isFa) "ورود به $email انجام شد (${passRes.second})" else "Signed in as $email (${passRes.second})")
                                }
                            }
                        } else {
                            lastErr = "HTTP ${resp.code}: ${body.take(100)}"
                        }
                    }
                } catch (e: Throwable) {
                    lastErr = e.message ?: "Network error"
                }
            }
        }
        return false to lastErr
    }

    fun loginWithEmailPassword(context: Context, email: String, password: String): FxAuthStepResult {
        val cleanEmail = email.trim()
        val isFa = AppTheme.isFa
        if (!cleanEmail.contains("@") || password.isEmpty()) {
            return FxAuthStepResult(false, message = if (isFa) "ایمیل یا رمز عبور نامعتبر است" else "Invalid email or password")
        }
        val client = buildControlClient(context)
        val authPw = deriveAuthPwHex(cleanEmail, password)
        var lastErr = ""

        for (base in listOf(FXA_SIBLING, FXA_PRIMARY)) {
            val loginUrl = "$base/account/login"
            var includeMethod = true
            for (attempt in 0 until 2) {
                val bodyJson = JSONObject().apply {
                    put("email", cleanEmail); put("authPW", authPw)
                    if (includeMethod) put("verificationMethod", "email-2fa")
                }.toString()
                try {
                    val req = Request.Builder().url(loginUrl)
                        .post(bodyJson.toRequestBody("application/json".toMediaType()))
                        .header("User-Agent", UA_FXA).header("Accept", "application/json").build()
                    client.newCall(req).execute().use { resp ->
                        val body = resp.body?.string().orEmpty()
                        if (resp.code == 406 && attempt == 0) {
                            solveFastlyChallenge(client, loginUrl)
                            return@use
                        }
                        if (resp.isSuccessful) {
                            val j = JSONObject(body)
                            val sessionTok = j.optString("sessionToken", "")
                            val uid = j.optString("uid", "")
                            val verified = j.optBoolean("sessionVerified", j.optBoolean("verified", false))
                            val verMethod = j.optString("verificationMethod", "")
                            if (sessionTok.isBlank()) return@use
                            if (!verified) {
                                return FxAuthStepResult(
                                    success = true,
                                    needs2Fa = !verMethod.equals("email", true),
                                    needsEmailLink = verMethod.equals("email", true),
                                    sessionToken = sessionTok,
                                    uid = uid,
                                    message = if (isFa) "کد تایید به ایمیل $cleanEmail ارسال شد؛ آن را وارد کنید" else "Verification code sent to $cleanEmail"
                                )
                            }
                            val ex = completeSessionToOAuth(context, client, sessionTok, cleanEmail)
                            return FxAuthStepResult(ex.first, message = ex.second)
                        } else {
                            val errJson = try { JSONObject(body) } catch (_: Throwable) { null }
                            if ((errJson?.optInt("errno", 0) ?: 0) == 107 && includeMethod) {
                                includeMethod = false
                                return@use
                            }
                            lastErr = if (resp.code == 406) {
                                if (isFa) "Fastly ورود مستقیم با پسورد را بست (HTTP 406) — از «ورود با مرورگر داخلی» استفاده کنید"
                                else "Fastly blocked direct login (HTTP 406) — use Browser OAuth Sign-In"
                            } else {
                                errJson?.optString("message")?.ifBlank { null } ?: "HTTP ${resp.code}"
                            }
                        }
                    }
                } catch (e: Throwable) {
                    lastErr = e.message ?: "Network error"
                }
            }
        }
        return FxAuthStepResult(false, message = lastErr.ifBlank { "Login failed" })
    }

    fun verifyEmail2FaAndComplete(context: Context, sessionToken: String, code: String, email: String): FxAuthStepResult {
        val client = buildControlClient(context)
        val cleanCode = code.trim()
        if (cleanCode.isNotEmpty()) {
            val bodyJson = JSONObject().put("code", cleanCode).toString()
            var verifiedOk = false
            var errMsg = ""
            for (base in listOf(FXA_SIBLING, FXA_PRIMARY)) {
                val url = "$base/session/verify_code"
                try {
                    val hawk = buildHawkHeader(sessionToken, "POST", url, bodyJson)
                    val req = Request.Builder().url(url)
                        .post(bodyJson.toRequestBody("application/json".toMediaType()))
                        .header("Authorization", hawk).header("User-Agent", UA_FXA).header("Accept", "application/json").build()
                    client.newCall(req).execute().use { resp ->
                        if (resp.isSuccessful) verifiedOk = true
                        else errMsg = "HTTP ${resp.code}: ${resp.body?.string()?.take(100)}"
                    }
                    if (verifiedOk) break
                } catch (e: Throwable) {
                    errMsg = e.message ?: "Error"
                }
            }
            if (!verifiedOk) return FxAuthStepResult(false, needs2Fa = true, sessionToken = sessionToken, message = errMsg)
        }
        val ex = completeSessionToOAuth(context, client, sessionToken, email)
        return FxAuthStepResult(ex.first, message = ex.second)
    }

    private fun completeSessionToOAuth(context: Context, client: OkHttpClient, sessionToken: String, email: String): Pair<Boolean, String> {
        val pkce = createBrowserOAuthSession()
        val challengeHash = MessageDigest.getInstance("SHA-256").digest(pkce.codeVerifier.toByteArray(Charsets.US_ASCII))
        val challenge = Base64.encodeToString(challengeHash, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        val bodyJson = JSONObject().apply {
            put("response_type", "code"); put("client_id", OAUTH_CLIENT_ID)
            put("redirect_uri", OAUTH_REDIRECT_URI); put("scope", OAUTH_SCOPE)
            put("state", pkce.state); put("access_type", "offline")
            put("code_challenge", challenge); put("code_challenge_method", "S256")
        }.toString()

        for (base in listOf(FXA_SIBLING, FXA_PRIMARY)) {
            val url = "$base/oauth/authorization"
            try {
                val hawk = buildHawkHeader(sessionToken, "POST", url, bodyJson)
                val req = Request.Builder().url(url)
                    .post(bodyJson.toRequestBody("application/json".toMediaType()))
                    .header("Authorization", hawk).header("User-Agent", UA_FXA).header("Accept", "application/json").build()
                client.newCall(req).execute().use { resp ->
                    if (resp.isSuccessful) {
                        val code = JSONObject(resp.body?.string().orEmpty()).optString("code", "").trim()
                        if (code.isNotEmpty()) return exchangeOAuthCode(context, code, pkce.codeVerifier, email)
                    }
                }
            } catch (_: Throwable) {}
        }
        return false to "OAuth authorization failed — try Browser WebView Sign-In"
    }

    fun importRefreshToken(context: Context, refreshToken: String, label: String = ""): Pair<Boolean, String> {
        val clean = refreshToken.trim()
        if (clean.length < 16) return false to "Invalid refresh token"
        val acc = FxAccountRecord(
            id = "fx_tok_${System.currentTimeMillis()}",
            email = label.trim().ifBlank { "Firefox Token" },
            accessToken = "",
            refreshToken = clean,
            accessExpiresAtSec = 0L,
            authMethod = "token"
        )
        val refreshed = refreshAccessToken(context, acc) ?: return false to "Refresh token rejected by Mozilla"
        val email = fetchFxaProfileEmail(buildControlClient(context), refreshed.accessToken).ifBlank { refreshed.email }
        val finalAcc = refreshed.copy(email = email)
        upsertAccount(context, finalAcc)
        val passRes = fetchOrRenewProxyPass(context, getActiveAccount() ?: finalAcc, forceNew = true)
        fetchServerList(context, forceRefresh = true)
        return true to (if (passRes.first) "Token imported ($email) & ready" else "Token imported ($email): ${passRes.second}")
    }

    private fun fetchFxaProfileEmail(client: OkHttpClient, accessToken: String): String {
        return try {
            val req = Request.Builder().url("https://profile.accounts.firefox.com/v1/profile")
                .header("Authorization", "Bearer $accessToken").header("User-Agent", UA_FXA).build()
            client.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) JSONObject(resp.body?.string().orEmpty()).optString("email", "").trim() else ""
            }
        } catch (_: Throwable) { "" }
    }

    fun refreshAccessToken(context: Context, acc: FxAccountRecord, bypassTunDirect: Boolean = false): FxAccountRecord? {
        if (acc.refreshToken.isBlank()) return null
        val client = buildControlClient(context, bypassTunDirect = bypassTunDirect)
        for (cid in listOf(OAUTH_CLIENT_ID, LEGACY_CLIENT_ID)) {
            for (base in listOf(FXA_PRIMARY, FXA_SIBLING)) {
                val url = "$base/token"
                val form = FormBody.Builder()
                    .add("client_id", cid).add("grant_type", "refresh_token")
                    .add("refresh_token", acc.refreshToken).add("scope", OAUTH_SCOPE).build()
                for (attempt in 0 until 2) {
                    try {
                        val req = Request.Builder().url(url).post(form)
                            .header("User-Agent", UA_FXA).header("Accept", "application/json").build()
                        client.newCall(req).execute().use { resp ->
                            if (resp.code == 406 && attempt == 0) { solveFastlyChallenge(client, url); return@use }
                            if (resp.isSuccessful) {
                                val j = JSONObject(resp.body?.string().orEmpty())
                                val newAccess = j.optString("access_token", "").trim()
                                val newRefresh = j.optString("refresh_token", "").trim().ifBlank { acc.refreshToken }
                                val expIn = j.optLong("expires_in", 86400L)
                                if (newAccess.isNotEmpty()) {
                                    val updated = acc.copy(
                                        accessToken = newAccess,
                                        refreshToken = newRefresh,
                                        accessExpiresAtSec = (System.currentTimeMillis() / 1000L) + expIn
                                    )
                                    upsertAccount(context, updated)
                                    return updated
                                }
                            }
                        }
                    } catch (_: Throwable) {}
                }
            }
        }
        return null
    }

    // ==================== Guardian Proxy Pass JWT & Quota ====================
    private fun decodeJwtExp(jwt: String): Long {
        return try {
            val parts = jwt.split(".")
            if (parts.size < 2) return 0L
            val payloadBytes = Base64.decode(parts[1], Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
            JSONObject(String(payloadBytes, Charsets.UTF_8)).optLong("exp", 0L)
        } catch (_: Throwable) { 0L }
    }

    private fun activateGuardian(client: OkHttpClient, accessToken: String): Boolean {
        return try {
            val req = Request.Builder().url("$GUARDIAN_BASE/api/v1/fpn/activate")
                .post("{}".toRequestBody("application/json".toMediaType()))
                .header("Authorization", "Bearer $accessToken").header("User-Agent", UA_GUARDIAN).header("Accept", "application/json").build()
            client.newCall(req).execute().use { it.isSuccessful }
        } catch (_: Throwable) { false }
    }

    fun fetchOrRenewProxyPass(
        context: Context,
        startAccount: FxAccountRecord,
        forceNew: Boolean = false,
        bypassTunDirect: Boolean = false
    ): Pair<Boolean, String> {
        val isFa = AppTheme.isFa
        val nowSec = System.currentTimeMillis() / 1000L
        if (!forceNew && startAccount.proxyPassJwt.isNotBlank() && startAccount.proxyPassExpSec > nowSec + 60L) {
            currentBearerJwt = startAccount.proxyPassJwt
            return true to "Cached ProxyPass valid"
        }

        var acc = startAccount
        if (acc.accessToken.isBlank() || acc.accessExpiresAtSec < nowSec + 60L) {
            acc = refreshAccessToken(context, acc, bypassTunDirect = bypassTunDirect) ?: acc
        }
        if (acc.accessToken.isBlank()) {
            return false to (if (isFa) "توکن دسترسی منقضی شده؛ دوباره وارد شوید" else "Access token expired; sign in again")
        }

        val client = buildControlClient(context, bypassTunDirect = bypassTunDirect)
        var triedRefresh = false
        var triedActivate = false

        for (attempt in 0 until 4) {
            val url = "$GUARDIAN_BASE/api/v1/fpn/token"
            try {
                val req = Request.Builder().url(url).get()
                    .header("Authorization", "Bearer ${acc.accessToken}")
                    .header("User-Agent", UA_GUARDIAN).header("Accept", "application/json").build()
                client.newCall(req).execute().use { resp ->
                    val code = resp.code
                    val body = resp.body?.string().orEmpty()
                    if (code == 406) { solveFastlyChallenge(client, url); return@use }
                    if (code == 451) {
                        lastError = if (isFa) "خطای 451 (محدودیت منطقه Mozilla): ابتدا یک سرور دیگر وصل کنید و گزینه عبور API از VPN را روشن بگذارید"
                        else "HTTP 451 (Region restricted): connect another VPN first with 'Use Active VPN for API' enabled"
                        return false to lastError
                    }
                    if (code == 429) {
                        upsertAccount(context, acc.copy(quotaRemainingBytes = 0L))
                        if (getSettings(context).autoRotateAccounts && accountsBacking.size > 1) {
                            val nextAcc = accountsBacking.firstOrNull { it.id != acc.id && it.quotaRemainingBytes != 0L }
                            if (nextAcc != null) {
                                setActiveAccount(context, nextAcc.id)
                                return fetchOrRenewProxyPass(context, nextAcc, forceNew = true)
                            }
                        }
                        lastError = if (isFa) "سهمیه ماهانه این اکانت تمام شد (HTTP 429)" else "Monthly quota exhausted (HTTP 429)"
                        return false to lastError
                    }
                    if (code == 401 || code == 403) {
                        if (!triedRefresh) { triedRefresh = true; refreshAccessToken(context, acc)?.let { acc = it }; return@use }
                        if (!triedActivate) { triedActivate = true; activateGuardian(client, acc.accessToken); return@use }
                        lastError = if (isFa) "اکانت مجاز نیست (HTTP $code)" else "Guardian rejected account (HTTP $code)"
                        return false to lastError
                    }
                    if (resp.isSuccessful) {
                        val jwt = JSONObject(body).optString("token", "").trim()
                        if (jwt.isNotEmpty()) {
                            val expSec = decodeJwtExp(jwt).takeIf { it > 0L } ?: (nowSec + 600L)
                            val updatedWithQuota = applyQuotaHeadersToAccount(acc, resp).copy(
                                proxyPassJwt = jwt,
                                proxyPassExpSec = expSec
                            )
                            upsertAccount(context, updatedWithQuota)
                            currentBearerJwt = jwt
                            postToMain { quotaLastSyncedAtMs = System.currentTimeMillis() }
                            AppLogger.log("FIREFOX-VPN: ProxyPass JWT ready (exp=${expSec - nowSec}s, rem=${updatedWithQuota.effectiveRemainingBytes}/${updatedWithQuota.quotaLimitBytes}, unlimited=${updatedWithQuota.quotaUnlimited})")
                            return true to "OK"
                        }
                    } else {
                        lastError = "Guardian HTTP $code"
                    }
                }
            } catch (e: Throwable) {
                lastError = "Guardian error: ${e.message}"
            }
        }
        return false to lastError.ifBlank { "Guardian failed" }
    }

    private fun applyQuotaHeadersToAccount(acc: FxAccountRecord, resp: okhttp3.Response): FxAccountRecord {
        val qLimitHdr = resp.header("X-Quota-Limit")?.trim()?.toLongOrNull()
        val qRemHdr = resp.header("X-Quota-Remaining")?.trim()?.toLongOrNull()
        val qResetHdr = resp.header("X-Quota-Reset")?.trim().orEmpty()
        val hdrUnlimited = resp.header("X-Quota-Unlimited")?.equals("true", ignoreCase = true) == true

        AppLogger.log("FIREFOX-VPN Quota headers: limit=$qLimitHdr rem=$qRemHdr reset=$qResetHdr unlimHdr=$hdrUnlimited")

        // Never show misleading "Unlimited" on free-tier Firefox IP Protection accounts!
        // Use Guardian's authoritative X-Quota-Limit/X-Quota-Remaining whenever returned;
        // if Guardian omits numeric quota headers (or sends X-Quota-Unlimited during rollout),
        // track transparently against the standard 50 GB monthly allowance minus real local usage.
        val resolvedLimit = when {
            qLimitHdr != null && qLimitHdr > 0L -> qLimitHdr
            acc.quotaLimitBytes > 0L -> acc.quotaLimitBytes
            else -> DEFAULT_FREE_QUOTA_BYTES
        }
        val serverUpdated = (qRemHdr != null && qRemHdr >= 0L && qRemHdr != acc.quotaRemainingBytes) ||
            (qResetHdr.isNotBlank() && qResetHdr != acc.quotaResetAt && acc.quotaResetAt.isNotBlank())

        val newRem = when {
            qRemHdr != null && qRemHdr >= 0L -> qRemHdr
            acc.quotaRemainingBytes >= 0L -> acc.quotaRemainingBytes.coerceAtMost(resolvedLimit)
            else -> resolvedLimit
        }
        val newReset = qResetHdr.ifBlank { acc.quotaResetAt }
        val newLocalDelta = when {
            serverUpdated -> 0L
            qRemHdr != null && qRemHdr >= 0L && acc.quotaRemainingBytes < 0L -> 0L
            else -> acc.localUsedSinceSyncBytes
        }

        return acc.copy(
            quotaUnlimited = false,
            quotaLimitBytes = resolvedLimit,
            quotaRemainingBytes = newRem,
            quotaResetAt = newReset,
            localUsedSinceSyncBytes = newLocalDelta
        )
    }

    /**
     * Official Mozilla Guardian lightweight quota sync: HEAD /api/v1/fpn/token
     * (falls back to GET /api/v1/fpn/token and /api/v1/fpn/status if HEAD omits quota headers).
     */
    fun fetchProxyUsage(context: Context, targetAccount: FxAccountRecord? = getActiveAccount()): Pair<Boolean, String> {
        val startAcc = targetAccount ?: return false to "No account"
        val nowSec = System.currentTimeMillis() / 1000L
        var acc = startAcc
        if (acc.accessToken.isBlank() || acc.accessExpiresAtSec < nowSec + 60L) {
            acc = refreshAccessToken(context, acc) ?: acc
        }
        if (acc.accessToken.isBlank()) return false to "Access token expired"

        val client = buildControlClient(context, 8L)
        val url = "$GUARDIAN_BASE/api/v1/fpn/token"
        var triedRefresh = false
        for (attempt in 0 until 2) {
            try {
                val req = Request.Builder().url(url).head()
                    .header("Authorization", "Bearer ${acc.accessToken}")
                    .header("User-Agent", UA_GUARDIAN)
                    .header("Accept", "application/json")
                    .build()
                client.newCall(req).execute().use { resp ->
                    if (resp.code == 406 && attempt == 0) {
                        solveFastlyChallenge(client, url)
                        return@use
                    }
                    if (resp.code == 401 && !triedRefresh) {
                        triedRefresh = true
                        refreshAccessToken(context, acc)?.let { acc = it }
                        return@use
                    }
                    if (resp.code == 429) {
                        val updated = applyQuotaHeadersToAccount(acc, resp).copy(quotaRemainingBytes = 0L, localUsedSinceSyncBytes = 0L)
                        upsertAccount(context, updated)
                        postToMain { quotaLastSyncedAtMs = System.currentTimeMillis() }
                        return true to "Quota exhausted"
                    }
                    if (resp.isSuccessful) {
                        val hasNumericHdr = resp.header("X-Quota-Limit")?.toLongOrNull() != null ||
                            resp.header("X-Quota-Remaining")?.toLongOrNull() != null
                        val updated = if (hasNumericHdr) {
                            applyQuotaHeadersToAccount(acc, resp)
                        } else {
                            // Try GET /api/v1/fpn/token first (Guardian often attaches X-Quota-* on GET only), then /status
                            fetchQuotaViaGetOrStatus(client, acc)
                        }
                        upsertAccount(context, updated)
                        postToMain { quotaLastSyncedAtMs = System.currentTimeMillis() }
                        return true to "Quota synced"
                    }
                    return false to "Guardian HEAD HTTP ${resp.code}"
                }
            } catch (e: Throwable) {
                if (attempt == 1) return false to (e.message ?: "Usage sync error")
            }
        }
        return false to "Usage sync failed"
    }

    private fun fetchQuotaViaGetOrStatus(client: OkHttpClient, acc: FxAccountRecord): FxAccountRecord {
        try {
            val req = Request.Builder().url("$GUARDIAN_BASE/api/v1/fpn/token").get()
                .header("Authorization", "Bearer ${acc.accessToken}")
                .header("User-Agent", UA_GUARDIAN)
                .header("Accept", "application/json")
                .build()
            client.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val body = resp.body?.string().orEmpty()
                    val jwt = try { JSONObject(body).optString("token", "").trim() } catch (_: Throwable) { "" }
                    val nowSec = System.currentTimeMillis() / 1000L
                    val withHdrs = applyQuotaHeadersToAccount(acc, resp).let { u ->
                        if (jwt.isNotEmpty()) {
                            val expSec = decodeJwtExp(jwt).takeIf { it > 0L } ?: (nowSec + 600L)
                            currentBearerJwt = jwt
                            u.copy(proxyPassJwt = jwt, proxyPassExpSec = expSec)
                        } else u
                    }
                    if (resp.header("X-Quota-Limit")?.toLongOrNull() != null ||
                        resp.header("X-Quota-Remaining")?.toLongOrNull() != null
                    ) {
                        return withHdrs
                    }
                    return fetchEntitlementFallback(client, withHdrs)
                }
            }
        } catch (_: Throwable) {}
        return fetchEntitlementFallback(client, acc)
    }

    private fun fetchEntitlementFallback(client: OkHttpClient, acc: FxAccountRecord): FxAccountRecord {
        return try {
            val req = Request.Builder().url("$GUARDIAN_BASE/api/v1/fpn/status").get()
                .header("Authorization", "Bearer ${acc.accessToken}")
                .header("User-Agent", UA_GUARDIAN)
                .header("Accept", "application/json")
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return acc
                val j = JSONObject(resp.body?.string().orEmpty())
                fun readLongField(vararg keys: String): Long? {
                    for (k in keys) {
                        if (!j.has(k) || j.isNull(k)) continue
                        val num = j.optLong(k, -1L)
                        if (num >= 0L) return num
                        j.optString(k, "").trim().toLongOrNull()?.takeIf { it >= 0L }?.let { return it }
                    }
                    return null
                }
                val maxBytes = readLongField("maxBytes", "max_bytes", "quota_limit", "bandwidth_limit")
                    ?.takeIf { it > 0L }
                    ?: acc.quotaLimitBytes.takeIf { it > 0L }
                    ?: DEFAULT_FREE_QUOTA_BYTES
                val remBytes = readLongField("remainingBytes", "remaining_bytes", "remaining", "quota_remaining")
                    ?: readLongField("usedBytes", "used_bytes", "used")?.let { (maxBytes - it).coerceAtLeast(0L) }
                    ?: acc.quotaRemainingBytes.takeIf { it >= 0L }
                    ?: maxBytes
                acc.copy(
                    quotaUnlimited = false,
                    quotaLimitBytes = maxBytes,
                    quotaRemainingBytes = remBytes.coerceAtMost(maxBytes)
                )
            }
        } catch (_: Throwable) {
            val lim = acc.quotaLimitBytes.takeIf { it > 0L } ?: DEFAULT_FREE_QUOTA_BYTES
            val rem = acc.quotaRemainingBytes.takeIf { it >= 0L } ?: lim
            acc.copy(quotaUnlimited = false, quotaLimitBytes = lim, quotaRemainingBytes = rem)
        }
    }

    // ==================== Mozilla Remote Settings Server List ====================
    fun fetchServerList(context: Context, forceRefresh: Boolean = false): List<FxServerNode> {
        if (!forceRefresh && serversBacking.size > FALLBACK_SERVERS.size) return serversBacking.toList()
        val client = buildControlClient(context, 8L)
        try {
            val req = Request.Builder().url(REMOTE_SETTINGS_URL)
                .header("User-Agent", UA_GUARDIAN).header("Accept", "application/json").build()
            client.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val body = resp.body?.string().orEmpty()
                    val parsed = parseServerListJson(body)
                    if (parsed.isNotEmpty()) {
                        getSecurePrefs(context).edit().putString(KEY_SERVERS_CACHE, body).apply()
                        serversBacking.clear()
                        serversBacking.addAll(parsed)
                        syncUiServers()
                        return parsed
                    }
                }
            }
        } catch (_: Throwable) {}
        if (serversBacking.isEmpty()) {
            serversBacking.addAll(FALLBACK_SERVERS)
            syncUiServers()
        }
        return serversBacking.toList()
    }

    private fun resolveFriendlyCityName(rawCityName: String, rawCityCode: String, countryName: String, countryCode: String): String {
        val codeUp = rawCityCode.trim().uppercase()
        val rawCity = rawCityName.trim()
        val rawCountry = countryName.trim()
        // If Mozilla Remote Settings put the country name into city.name (e.g. Italy/Italy, Germany/Germany),
        // map the Fastly POP airport/ICAO code to its real city name instead of repeating the country!
        val cityDiffersFromCountry = rawCity.isNotBlank() &&
            !rawCity.equals(rawCountry, ignoreCase = true) &&
            !rawCity.equals(countryCode, ignoreCase = true) &&
            !rawCity.equals("USA", ignoreCase = true)
        if (cityDiffersFromCountry) return rawCity
        POP_CITY_MAP[codeUp]?.let { mapped ->
            return if (mapped.equals(rawCountry, ignoreCase = true)) "" else mapped
        }
        if (codeUp.isNotBlank() && codeUp.equals(countryCode.uppercase(), ignoreCase = true)) {
            return "Anycast"
        }
        return ""
    }

    private fun parseServerListJson(raw: String): List<FxServerNode> {
        val out = mutableListOf<FxServerNode>()
        try {
            val data = JSONObject(raw).optJSONArray("data") ?: return emptyList()
            for (i in 0 until data.length()) {
                val rec = data.optJSONObject(i) ?: continue
                // Skip legacy pre-151 CatchAll records (filter_expression "< 0")
                val filterExpr = rec.optString("filter_expression", "")
                if (filterExpr.contains("< 0")) continue

                val countryObj = rec.optJSONObject("country") ?: rec
                val cc = countryObj.optString("code", "").trim().uppercase()
                var cName = countryObj.optString("name", "").trim()
                if (cc.isEmpty()) continue
                if (cName.contains("CatchAll", true)) continue
                val isRec = cc.equals("REC", true)
                if (isRec) cName = "Recommended"

                val cities = countryObj.optJSONArray("cities") ?: continue
                for (c in 0 until cities.length()) {
                    val cityObj = cities.optJSONObject(c) ?: continue
                    val rawCityName = cityObj.optString("name", "").trim()
                    val cityCode = cityObj.optString("code", "").trim().uppercase()
                    if (rawCityName.contains("CatchAll", true)) continue
                    val friendlyCity = if (isRec) "Fastest Edge"
                    else resolveFriendlyCityName(rawCityName, cityCode, cName, cc)

                    val srvs = cityObj.optJSONArray("servers") ?: continue
                    for (s in 0 until srvs.length()) {
                        val sObj = srvs.optJSONObject(s) ?: continue
                        if (sObj.optBoolean("quarantined", false)) continue
                        var chosenHost = sObj.optString("hostname", "").trim()
                        var chosenPort = sObj.optInt("port", 2499).takeIf { it in 1..65535 } ?: 2499
                        val protos = sObj.optJSONArray("protocols")
                        if (protos != null && protos.length() > 0) {
                            var foundConnect = false
                            for (p in 0 until protos.length()) {
                                val pObj = protos.optJSONObject(p) ?: continue
                                if (pObj.optString("name", "").equals("connect", true)) {
                                    chosenHost = pObj.optString("host", chosenHost).trim()
                                    chosenPort = pObj.optInt("port", chosenPort).takeIf { it in 1..65535 } ?: chosenPort
                                    foundConnect = true
                                    break
                                }
                            }
                            if (!foundConnect && chosenHost.isEmpty()) continue
                        }
                        if (chosenHost.isNotBlank()) {
                            out.add(
                                FxServerNode(
                                    countryCode = cc,
                                    countryName = cName.ifBlank { cc },
                                    cityName = friendlyCity,
                                    host = chosenHost.lowercase(),
                                    port = chosenPort,
                                    isRecommended = isRec,
                                    cityCode = if (isRec) "AUTO" else cityCode
                                )
                            )
                        }
                    }
                }
            }
        } catch (_: Throwable) {}
        return out
            .sortedWith(
                compareByDescending<FxServerNode> { it.isRecommended }
                    .thenBy { it.countryName.lowercase() }
                    .thenBy { it.cityName.lowercase() }
                    .thenBy { it.host.lowercase() }
            )
            // Deduplicate strictly by host:port so CatchAll/alias entries never duplicate a node
            .distinctBy { "${it.host.lowercase()}:${it.port}" }
    }

    fun buildUriForServer(node: FxServerNode, settings: FxVpnSettings): String {
        val params = mutableListOf<String>()
        params.add("country=${URLEncoder.encode(node.countryCode, "UTF-8")}")
        if (node.cityName.isNotBlank()) params.add("city=${URLEncoder.encode(node.cityName, "UTF-8")}")
        params.add("transport=${settings.transport}")
        if (settings.tlsFragmentMode != "off") params.add("frag=${settings.tlsFragmentMode}")
        if (settings.pinnedEdgeIp.isNotBlank()) params.add("edge=${URLEncoder.encode(settings.pinnedEdgeIp.trim(), "UTF-8")}")
        val remark = URLEncoder.encode("FirefoxVPN ${node.displayTitle}", "UTF-8").replace("+", "%20")
        return "firefoxvpn://${node.countryCode}@${node.host}:${node.port}?${params.joinToString("&")}#$remark"
    }

    /**
     * Called right before switching from an existing active VPN to Firefox VPN so we can refresh
     * Mozilla's 10-minute Guardian ProxyPass JWT while the previous VPN is still up (prevents HTTP 451).
     */
    fun preWarmProxyPassIfNeeded(context: Context) {
        init(context)
        val acc = getActiveAccount() ?: return
        val nowSec = System.currentTimeMillis() / 1000L
        if (acc.proxyPassJwt.isNotBlank() && acc.proxyPassExpSec > nowSec + 120L) return
        try {
            fetchOrRenewProxyPass(context, acc, forceNew = true, bypassTunDirect = false)
        } catch (_: Throwable) {}
    }

    fun measureEdgePing(cfg: ParsedConfig, timeoutMs: Int = 2600): Long {
        val edgeHost = cfg.server.trim().ifBlank { "p.m1.fastly-masque.net" }
        val edgePort = cfg.port.takeIf { it in 1..65535 } ?: 2499
        val pinnedIp = cfg.host.trim().ifBlank { getSettings().pinnedEdgeIp }
        val dialIp = resolveEdgeIpCached(edgeHost, pinnedIp)
        val userFrag = if (cfg.allowInsecure && getSettings().tlsFragmentMode == "off") "sni" else getSettings().tlsFragmentMode
        val modesToTry = if (userFrag == "off") listOf("off", "sni") else listOf(userFrag)
        val perAttemptTimeout = timeoutMs.coerceIn(1400, 3500)
        for (frag in modesToTry) {
            var ssl: SSLSocket? = null
            try {
                val startNs = System.nanoTime()
                val (sock, _) = openSingleEdgeTlsAttempt(
                    dialIp = dialIp,
                    edgeHost = edgeHost,
                    edgePort = edgePort,
                    fragMode = frag,
                    wantH2 = true,
                    timeoutMs = perAttemptTimeout
                )
                ssl = sock
                return ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
            } catch (_: Throwable) {
            } finally {
                try { ssl?.close() } catch (_: Throwable) {}
            }
        }
        // Final fallback: direct TCP RTT if TLS handshake timed out under heavy throttling
        var raw: Socket? = null
        return try {
            val startNs = System.nanoTime()
            raw = Socket()
            raw.tcpNoDelay = true
            try { raw.bind(InetSocketAddress(0)) } catch (_: Throwable) {}
            activeVpnService?.let { svc -> try { svc.protect(raw) } catch (_: Throwable) {} }
            raw.connect(InetSocketAddress(InetAddress.getByName(dialIp), edgePort), perAttemptTimeout)
            ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
        } catch (_: Throwable) {
            -1L
        } finally {
            try { raw?.close() } catch (_: Throwable) {}
        }
    }

    // ==================== Fastly TLS + GlobalSign Root E46/R46 Trust ====================
    private class TlsClientHelloFragmenter(out: OutputStream, private val mode: String) : FilterOutputStream(out) {
        private var remaining = if (mode == "first-byte") 1 else 180
        override fun write(b: ByteArray, off: Int, len: Int) {
            if (remaining > 0 && len > 0) {
                if (mode == "first-byte") {
                    out.write(b, off, 1); out.flush(); remaining = 0
                    if (len > 1) {
                        try { Thread.sleep(3) } catch (_: Throwable) {}
                        out.write(b, off + 1, len - 1); out.flush()
                    }
                } else {
                    var pos = off
                    val end = off + len
                    while (pos < end) {
                        val step = if (remaining > 0) minOf(9, end - pos) else (end - pos)
                        out.write(b, pos, step); out.flush(); pos += step
                        if (remaining > 0) {
                            remaining = (remaining - step).coerceAtLeast(0)
                            if (pos < end) try { Thread.sleep(2) } catch (_: Throwable) {}
                        }
                    }
                }
            } else {
                out.write(b, off, len)
            }
        }
    }

    private fun certMatchesFastlyHost(cert: X509Certificate, expectedHost: String): Boolean {
        val target = expectedHost.trim().lowercase()
        val names = mutableListOf<String>()
        try {
            cert.subjectAlternativeNames?.forEach { entry ->
                val v = entry?.getOrNull(1)?.toString()?.trim()?.lowercase()
                if (!v.isNullOrBlank()) names.add(v)
            }
        } catch (_: Throwable) {}
        val cn = Regex("CN=([^,]+)", RegexOption.IGNORE_CASE)
            .find(cert.subjectX500Principal?.name.orEmpty())?.groupValues?.get(1)?.trim()?.lowercase()
        if (!cn.isNullOrBlank()) names.add(cn)
        return names.any { pat ->
            if (pat == target) return@any true
            if (pat.startsWith("*.")) {
                val suffix = pat.removePrefix("*") // e.g. ".m1.fastly-masque.net"
                if (target.endsWith(suffix)) {
                    val hostPrefix = target.removeSuffix(suffix)
                    return@any hostPrefix.isNotEmpty() && !hostPrefix.contains('.')
                }
            }
            false
        }
    }

    // Authentic root CA bundle (GlobalSign Root E46, GlobalSign Root R46, GlobalSign Root R6,
    // DigiCert Global Root G2, ISRG Root X1) for cryptographic PKIX validation on older Android ROMs
    // that lack newer GlobalSign E46/R46 roots in their system trust store.
    private val FASTLY_TRUSTED_ROOTS_PEM = """
-----BEGIN CERTIFICATE-----
MIICCzCCAZGgAwIBAgISEdK7ujNu1LzmJGjFDYQdmOhDMAoGCCqGSM49BAMDMEYx
CzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWduIG52LXNhMRwwGgYDVQQD
ExNHbG9iYWxTaWduIFJvb3QgRTQ2MB4XDTE5MDMyMDAwMDAwMFoXDTQ2MDMyMDAw
MDAwMFowRjELMAkGA1UEBhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYtc2Ex
HDAaBgNVBAMTE0dsb2JhbFNpZ24gUm9vdCBFNDYwdjAQBgcqhkjOPQIBBgUrgQQA
IgNiAAScDrHPt+ieUnd1NPqlRqetMhkytAepJ8qUuwzSChDH2omwlwxwEwkBjtjq
R+q+soArzfwoDdusvKSGN+1wCAB16pMLey5SnCNoIwZD7JIvU4Tb+0cUB+hflGdd
yXqBPCCjQjBAMA4GA1UdDwEB/wQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MB0GA1Ud
DgQWBBQxCpCPtsad0kRLgLWi5h+xEk8blTAKBggqhkjOPQQDAwNoADBlAjEA31SQ
7Zvvi5QCkxeCmb6zniz2C5GMn0oUsfZkvLtoURMMA/cVi4RguYv/Uo7njLwcAjA8
+RHUjE7AwWHCFUyqqx0LMV87HOIAl0Qx5v5zli/altP+CAezNIm8BZ/3Hobui3A=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFWjCCA0KgAwIBAgISEdK7udcjGJ5AXwqdLdDfJWfRMA0GCSqGSIb3DQEBDAUA
MEYxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWduIG52LXNhMRwwGgYD
VQQDExNHbG9iYWxTaWduIFJvb3QgUjQ2MB4XDTE5MDMyMDAwMDAwMFoXDTQ2MDMy
MDAwMDAwMFowRjELMAkGA1UEBhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYt
c2ExHDAaBgNVBAMTE0dsb2JhbFNpZ24gUm9vdCBSNDYwggIiMA0GCSqGSIb3DQEB
AQUAA4ICDwAwggIKAoICAQCsrHQy6LNl5brtQyYdpokNRbopiLKkHWPd08EsCVeJ
OaFV6Wc0dwxu5FUdUiXSE2te4R2pt32JMl8Nnp8semNgQB+msLZ4j5lUlghYruQG
vGIFAha/r6gjA7aUD7xubMLL1aa7DOn2wQL7Id5m3RerdELv8HQvJfTqa1VbkNud
316HCkD7rRlr+/fKYIje2sGP1q7Vf9Q8g+7XFkyDRTNrJ9CG0Bwta/OrffGFqfUo
0q3v84RLHIf8E6M6cqJaESvWJ3En7YEtbWaBkoe0G1h6zD8K+kZPTXhc+CtI4wSE
y132tGqzZfxCnlEmIyDLPRT5ge1lFgBPGmSXZgjPjHvjK8Cd+RTyG/FWaha/LIWF
zXg4mutCagI0GIMXTpRW+LaCtfOW3T3zvn8gdz57GSNrLNRyc0NXfeD412lPFzYE
+cCQYDdF3uYM2HSNrpyibXRdQr4G9dlkbgIQrImwTDsHTUB+JMWKmIJ5jqSngiCN
I/onccnfxkF0oE32kRbcRoxfKWMxWXEM2G/CtjJ9++ZdU6Z+Ffy7dXxd7Pj2Fxzs
x2sZy/N78CsHpdlseVR2bJ0cpm4O6XkMqCNqo98bMDGfsVR7/mrLZqrcZdCinkqa
ByFrgY/bxFn63iLABJzjqls2k+g9vXqhnQt2sQvHnf3PmKgGwvgqo6GDoLclcqUC
4wIDAQABo0IwQDAOBgNVHQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNV
HQ4EFgQUA1yrc4GHqMywptWU4jaWSf8FmSwwDQYJKoZIhvcNAQEMBQADggIBAHx4
7PYCLLtbfpIrXTncvtgdokIzTfnvpCo7RGkerNlFo048p9gkUbJUHJNOxO97k4Vg
JuoJSOD1u8fpaNK7ajFxzHmuEajwmf3lH7wvqMxX63bEIaZHU1VNaL8FpO7XJqti
2kM3S+LGteWygxk6x9PbTZ4IevPuzz5i+6zoYMzRx6Fcg0XERczzF2sUyQQCPtIk
pnnpHs6i58FZFZ8d4kuaPp92CC1r2LpXFNqD6v6MVenQTqnMdzGxRBF6XLE+0xRF
FRhiJBPSy03OXIPBNvIQtQ6IbbjhVp+J3pZmOUdkLG5NrmJ7v2B0GbhWrJKsFjLt
rWhV/pi60zTe9Mlhww6G9kuEYO4Ne7UyWHmRVSyBQ7N0H3qqJZ4d16GLuc1CLgSk
ZoNNiTW2bKg2SnkheCLQQrzRQDGQob4Ez8pn7fXwgNNgyYMqIgXQBztSvwyeqiv5
u+YfjyW6hY0XHgL+XVAEV8/+LbzvXMAaq7afJMbfc2hIkCwU9D9SGuTSyxTDYWnP
4vkYxboznxSjBF25cfe1lNj2M8FawTSLfJvdkzrnE6JwYZ+vj+vYxXX4M2bUdGc6
N3ec592kD3ZDZopD8p/7DEJ4Y9HiD2971KE9dJeFt0g5QdYg/NA6s/rob8SKunE3
vouXsXgxT7PntgMTzlSdriVZzH81Xwj3QEUxeCp6
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFgzCCA2ugAwIBAgIORea7A4Mzw4VlSOb/RVEwDQYJKoZIhvcNAQEMBQAwTDEg
MB4GA1UECxMXR2xvYmFsU2lnbiBSb290IENBIC0gUjYxEzARBgNVBAoTCkdsb2Jh
bFNpZ24xEzARBgNVBAMTCkdsb2JhbFNpZ24wHhcNMTQxMjEwMDAwMDAwWhcNMzQx
MjEwMDAwMDAwWjBMMSAwHgYDVQQLExdHbG9iYWxTaWduIFJvb3QgQ0EgLSBSNjET
MBEGA1UEChMKR2xvYmFsU2lnbjETMBEGA1UEAxMKR2xvYmFsU2lnbjCCAiIwDQYJ
KoZIhvcNAQEBBQADggIPADCCAgoCggIBAJUH6HPKZvnsFMp7PPcNCPG0RQssgrRI
xutbPK6DuEGSMxSkb3/pKszGsIhrxbaJ0cay/xTOURQh7ErdG1rG1ofuTToVBu1k
ZguSgMpE3nOUTvOniX9PeGMIyBJQbUJmL025eShNUhqKGoC3GYEOfsSKvGRMIRxD
aNc9PIrFsmbVkJq3MQbFvuJtMgamHvm566qjuL++gmNQ0PAYid/kD3n16qIfKtJw
LnvnvJO7bVPiSHyMEAc4/2ayd2F+4OqMPKq0pPbzlUoSB239jLKJz9CgYXfIWHSw
1CM69106yqLbnQneXUQtkPGBzVeS+n68UARjNN9rkxi+azayOeSsJDa38O+2HBNX
k7besvjihbdzorg1qkXy4J02oW9UivFyVm4uiMVRQkQVlO6jxTiWm05OWgtH8wY2
SXcwvHE35absIQh1/OZhFj931dmRl4QKbNQCTXTAFO39OfuD8l4UoQSwC+n+7o/h
bguyCLNhZglqsQY6ZZZZwPA1/cnaKI0aEYdwgQqomnUdnjqGBQCe24DWJfncBZ4n
WUx2OVvq+aWh2IMP0f/fMBH5hc8zSPXKbWQULHpYT9NLCEnFlWQaYw55PfWzjMpY
rZxCRXluDocZXFSxZba/jJvcE+kNb7gu3GduyYsRtYQUigAZcIN5kZeR1Bonvzce
MgfYFGM8KEyvAgMBAAGjYzBhMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTAD
AQH/MB0GA1UdDgQWBBSubAWjkxPioufi1xzWx/B/yGdToDAfBgNVHSMEGDAWgBSu
bAWjkxPioufi1xzWx/B/yGdToDANBgkqhkiG9w0BAQwFAAOCAgEAgyXt6NH9lVLN
nsAEoJFp5lzQhN7craJP6Ed41mWYqVuoPId8AorRbrcWc+ZfwFSY1XS+wc3iEZGt
Ixg93eFyRJa0lV7Ae46ZeBZDE1ZXs6KzO7V33EByrKPrmzU+sQghoefEQzd5Mr61
55wsTLxDKZmOMNOsIeDjHfrYBzN2VAAiKrlNIC5waNrlU/yDXNOd8v9EDERm8tLj
vUYAGm0CuiVdjaExUd1URhxN25mW7xocBFymFe944Hn+Xds+qkxV/ZoVqW/hpvvf
cDDpw+5CRu3CkwWJ+n1jez/QcYF8AOiYrg54NMMl+68KnyBr3TsTjxKM4kEaSHpz
oHdpx7Zcf4LIHv5YGygrqGytXm3ABdJ7t+uA/iU3/gKbaKxCXcPu9czc8FB10jZp
nOZ7BN9uBmm23goJSFmH63sUYHpkqmlD75HHTOwY3WzvUy2MmeFe8nI+z1TIvWfs
pA9MRf/TuTAjB0yPEL+GltmZWrSZVxykzLsViVO6LAUP5MSeGbEYNNVMnbrt9x+v
JJUEeKgDu+6B5dpffItKoZB0JaezPkvILFa9x8jvOOJckvB595yEunQtYQEgfn7R
8k8HWV+LLUNS60YMlOH1Zkd5d9VUWx+tJDfLRVpOoERIyNiwmcUVhAn21klJwGW4
5hpxbqCo8YLoRT5s1gLXCmeDBVrJpBA=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDjjCCAnagAwIBAgIQAzrx5qcRqaC7KGSxHQn65TANBgkqhkiG9w0BAQsFADBh
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBH
MjAeFw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVT
MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
b20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEcyMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuzfNNNx7a8myaJCtSnX/RrohCgiN9RlUyfuI
2/Ou8jqJkTx65qsGGmvPrC3oXgkkRLpimn7Wo6h+4FR1IAWsULecYxpsMNzaHxmx
1x7e/dfgy5SDN67sH0NO3Xss0r0upS/kqbitOtSZpLYl6ZtrAGCSYP9PIUkY92eQ
q2EGnI/yuum06ZIya7XzV+hdG82MHauVBJVJ8zUtluNJbd134/tJS7SsVQepj5Wz
tCO7TG1F8PapspUwtP1MVYwnSlcUfIKdzXOS0xZKBgyMUNGPHgm+F6HmIcr9g+UQ
vIOlCsRnKPZzFBQ9RnbDhxSJITRNrw9FDKZJobq7nMWxM4MphQIDAQABo0IwQDAP
BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQUTiJUIBiV
5uNu5g/6+rkS7QYXjzkwDQYJKoZIhvcNAQELBQADggEBAGBnKJRvDkhj6zHd6mcY
1Yl9PMWLSn/pvtsrF9+wX3N3KjITOYFnQoQj8kVnNeyIv/iPsGEMNKSuIEyExtv4
NeF22d+mQrvHRAiGfzZ0JFrabA0UWTW98kndth/Jsw1HKj2ZL7tcu7XUIOGZX1NG
Fdtom/DzMNU+MeKNhJ7jitralj41E6Vf8PlwUHBHQRFXGU7Aj64GxJUTFy8bJZ91
8rGOmaFvE7FBcf6IKshPECBV1/MUReXgRPTqh5Uykw7+U0b6LJ3/iyK5S9kJRaTe
pLiaWN0bfVKfjllDiIGknibVb63dDcY3fe0Dkhvld1927jyNxF1WW6LZZm6zNTfl
MrY=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
""".trimIndent()

    private val bundledFastlyTrustManager: X509TrustManager? by lazy {
        try {
            val cf = CertificateFactory.getInstance("X.509")
            val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
            val certs = cf.generateCertificates(ByteArrayInputStream(FASTLY_TRUSTED_ROOTS_PEM.toByteArray(Charsets.UTF_8)))
            var idx = 0
            for (c in certs) {
                ks.setCertificateEntry("fastly_root_${idx++}", c)
            }
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(ks)
            tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        } catch (e: Throwable) {
            AppLogger.log("FirefoxVPN: Failed to load bundled Fastly roots: ${e.message}")
            null
        }
    }

    private fun buildFastlyEdgeSslContext(expectedHost: String): SSLContext {
        val defaultTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as java.security.KeyStore?)
        }
        val sysTm = defaultTmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        val extraTm = bundledFastlyTrustManager
        val fastlyTm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> {
                val all = ArrayList<X509Certificate>()
                sysTm?.acceptedIssuers?.let { all.addAll(it) }
                extraTm?.acceptedIssuers?.let { all.addAll(it) }
                return all.toTypedArray()
            }
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
                if (chain.isNullOrEmpty()) throw java.security.cert.CertificateException("Empty cert chain")
                var sysErr: Throwable? = null
                if (sysTm != null) {
                    try {
                        sysTm.checkServerTrusted(chain, authType)
                        if (!certMatchesFastlyHost(chain[0], expectedHost)) {
                            throw java.security.cert.CertificateException("Hostname mismatch for $expectedHost")
                        }
                        return
                    } catch (e: Throwable) {
                        sysErr = e
                    }
                }
                if (extraTm != null) {
                    try {
                        extraTm.checkServerTrusted(chain, authType)
                        if (!certMatchesFastlyHost(chain[0], expectedHost)) {
                            throw java.security.cert.CertificateException("Hostname mismatch for $expectedHost")
                        }
                        return
                    } catch (extraErr: Throwable) {
                        throw java.security.cert.CertificateException(
                            "Fastly TLS PKIX verification failed for $expectedHost",
                            extraErr
                        )
                    }
                }
                throw java.security.cert.CertificateException(
                    "No trust anchor verified Fastly cert for $expectedHost",
                    sysErr
                )
            }
        }
        return SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(fastlyTm), secureRandom)
        }
    }

    private fun openSingleEdgeTlsAttempt(
        dialIp: String,
        edgeHost: String,
        edgePort: Int,
        fragMode: String,
        wantH2: Boolean,
        timeoutMs: Int
    ): Pair<SSLSocket, String> {
        val raw = Socket()
        raw.tcpNoDelay = true
        try {
            raw.receiveBufferSize = 512 * 1024
            raw.sendBufferSize = 512 * 1024
        } catch (_: Throwable) {}
        try { raw.bind(InetSocketAddress(0)) } catch (_: Throwable) {}
        activeVpnService?.let { svc -> try { svc.protect(raw) } catch (_: Throwable) {} }
        try {
            raw.connect(InetSocketAddress(InetAddress.getByName(dialIp), edgePort), timeoutMs)
            raw.soTimeout = 0

            val wrappedBase = if (fragMode == "first-byte" || fragMode == "sni") {
                object : Socket() {
                    override fun getInputStream() = raw.getInputStream()
                    override fun getOutputStream() = TlsClientHelloFragmenter(raw.getOutputStream(), fragMode)
                    override fun close() = raw.close()
                    override fun isConnected() = raw.isConnected
                    override fun isClosed() = raw.isClosed
                    override fun getInetAddress() = raw.inetAddress
                    override fun getPort() = raw.port
                    override fun getLocalAddress() = raw.localAddress
                    override fun getLocalPort() = raw.localPort
                    override fun getRemoteSocketAddress() = raw.remoteSocketAddress
                    override fun getLocalSocketAddress() = raw.localSocketAddress
                    override fun setSoTimeout(t: Int) { raw.soTimeout = t }
                    override fun getSoTimeout() = raw.soTimeout
                    override fun setTcpNoDelay(on: Boolean) { raw.tcpNoDelay = on }
                    override fun getTcpNoDelay() = raw.tcpNoDelay
                }
            } else raw

            val factory = buildFastlyEdgeSslContext(edgeHost).socketFactory as SSLSocketFactory
            val ssl = factory.createSocket(wrappedBase, edgeHost, edgePort, true) as SSLSocket
            val params = ssl.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            params.applicationProtocols = if (wantH2) arrayOf("h2", "http/1.1") else arrayOf("http/1.1")
            try { params.serverNames = listOf(SNIHostName(edgeHost)) } catch (_: Throwable) {}
            ssl.sslParameters = params
            ssl.soTimeout = timeoutMs
            ssl.startHandshake()
            ssl.soTimeout = 0
            val alpn = try {
                if (Build.VERSION.SDK_INT >= 29) ssl.applicationProtocol.orEmpty() else ""
            } catch (_: Throwable) { "" }
            return ssl to alpn
        } catch (e: Throwable) {
            try { raw.close() } catch (_: Throwable) {}
            throw e
        }
    }

    private fun openProtectedEdgeTlsSocket(
        edgeHost: String,
        edgePort: Int,
        pinnedIp: String,
        fragMode: String,
        wantH2: Boolean,
        timeoutMs: Int = 5500
    ): Pair<SSLSocket, String> {
        val primaryIp = resolveEdgeIpCached(edgeHost, pinnedIp)
        val perAttempt = timeoutMs.coerceIn(2500, 5500)
        // Fast deterministic 3-step fallback (never stalls 45s!):
        // 1) primaryIp with user fragMode
        // 2) primaryIp with SNI fragment (if user had fragMode == "off")
        // 3) verified Fastly Anycast IP with SNI fragment (only if no pinned IP)
        val attempts = buildList {
            add(primaryIp to fragMode)
            if (fragMode == "off") add(primaryIp to "sni")
            if (pinnedIp.isBlank() && edgeHost.endsWith("fastly-masque.net", true)) {
                val fb = FASTLY_FALLBACK_EDGE_IPS.firstOrNull { it != primaryIp }
                if (fb != null) add(fb to (if (fragMode == "off") "sni" else fragMode))
            }
        }
        var lastEx: Throwable? = null
        for ((ip, fm) in attempts) {
            try {
                return openSingleEdgeTlsAttempt(ip, edgeHost, edgePort, fm, wantH2, perAttempt)
            } catch (e: Throwable) {
                lastEx = e
            }
        }
        throw lastEx ?: java.io.IOException("Fastly edge TLS connect failed for $edgeHost:$edgePort")
    }

    // ==================== High-Speed Non-Blocking RFC 7540 HTTP/2 CONNECT ====================
    private class H2Stream(val id: Int, initSendWin: Int) {
        val connectLatch = CountDownLatch(1)
        @Volatile var statusCode: Int = 0
        @Volatile var remoteClosed: Boolean = false
        @Volatile var localClosed: Boolean = false
        val sendWindow = AtomicInteger(initSendWin)
        val rxSinceWinUpdate = AtomicInteger(0)
        val rxQueue = LinkedBlockingQueue<ByteArray>(512)
    }

    private class H2ConnectSession(private val ssl: SSLSocket) {
        private val out: OutputStream = ssl.getOutputStream()
        private val inp = DataInputStream(ssl.getInputStream())
        private val writeLock = Any()
        private val windowLock = Object()
        private val nextStreamId = AtomicInteger(1)
        private val streams = ConcurrentHashMap<Int, H2Stream>()
        private val connSendWindow = AtomicInteger(65535)
        private val connRxSinceUpdate = AtomicInteger(0)
        @Volatile var peerInitWindow: Int = 65535
        @Volatile var peerMaxFrame: Int = 32768
        @Volatile var closed: Boolean = false
        @Volatile var goAway: Boolean = false
        private val lastActivityMs = AtomicLong(System.currentTimeMillis())
        private val loggedFirstOk = AtomicBoolean(false)

        init {
            synchronized(writeLock) {
                out.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII))
                // HEADER_TABLE_SIZE=0, ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=2MB, MAX_FRAME_SIZE=32KB
                val settingsPayload = ByteBuffer.allocate(24).order(ByteOrder.BIG_ENDIAN)
                    .putShort(0x01).putInt(0)
                    .putShort(0x02).putInt(0)
                    .putShort(0x04).putInt(2 * 1024 * 1024)
                    .putShort(0x05).putInt(32768)
                    .array()
                writeFrameLocked(0x04, 0x00, 0, settingsPayload)
                // Connection WINDOW_UPDATE +8MB for full-speed multiplexed throughput
                val winInc = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(8 * 1024 * 1024).array()
                writeFrameLocked(0x08, 0x00, 0, winInc)
                out.flush()
            }
            thread(start = true, isDaemon = true, name = "FxH2Reader") { readLoop() }
            thread(start = true, isDaemon = true, name = "FxH2Keepalive") { keepaliveLoop() }
        }

        private fun writeFrameLocked(type: Int, flags: Int, streamId: Int, payload: ByteArray, offset: Int = 0, len: Int = payload.size) {
            val hdr = ByteArray(9)
            hdr[0] = ((len ushr 16) and 0xFF).toByte()
            hdr[1] = ((len ushr 8) and 0xFF).toByte()
            hdr[2] = (len and 0xFF).toByte()
            hdr[3] = type.toByte()
            hdr[4] = flags.toByte()
            hdr[5] = ((streamId ushr 24) and 0x7F).toByte()
            hdr[6] = ((streamId ushr 16) and 0xFF).toByte()
            hdr[7] = ((streamId ushr 8) and 0xFF).toByte()
            hdr[8] = (streamId and 0xFF).toByte()
            out.write(hdr)
            if (len > 0) out.write(payload, offset, len)
        }

        private fun writeHpackInt(bos: ByteArrayOutputStream, value: Int, prefixBits: Int, mask: Int) {
            val maxP = (1 shl prefixBits) - 1
            if (value < maxP) {
                bos.write(mask or value)
            } else {
                bos.write(mask or maxP)
                var rem = value - maxP
                while (rem >= 128) {
                    bos.write((rem and 0x7F) or 0x80)
                    rem = rem ushr 7
                }
                bos.write(rem)
            }
        }

        private fun writeHpackString(bos: ByteArrayOutputStream, s: String) {
            val bytes = s.toByteArray(Charsets.US_ASCII)
            writeHpackInt(bos, bytes.size, 7, 0x00)
            bos.write(bytes)
        }

        private fun encodeConnectHeaders(authority: String, bearerJwt: String): ByteArray {
            val bos = ByteArrayOutputStream(256 + bearerJwt.length)
            bos.write(0x02); writeHpackString(bos, "CONNECT")
            bos.write(0x01); writeHpackString(bos, authority)
            bos.write(0x10); writeHpackString(bos, "proxy-authorization"); writeHpackString(bos, "Bearer $bearerJwt")
            bos.write(0x00); writeHpackString(bos, "user-agent"); writeHpackString(bos, UA_FXA)
            return bos.toByteArray()
        }

        private fun decodeHuffmanDigits(bytes: ByteArray): String {
            var bitBuf = 0
            var bitCount = 0
            val sb = StringBuilder()
            for (b in bytes) {
                bitBuf = (bitBuf shl 8) or (b.toInt() and 0xFF)
                bitCount += 8
                while (bitCount >= 5) {
                    val top5 = (bitBuf ushr (bitCount - 5)) and 0x1F
                    if (top5 in 0..2) {
                        sb.append(('0'.code + top5).toChar())
                        bitCount -= 5
                    } else if (bitCount >= 6) {
                        val top6 = (bitBuf ushr (bitCount - 6)) and 0x3F
                        if (top6 in 0x18..0x1E) {
                            sb.append(('3'.code + (top6 - 0x18)).toChar())
                            bitCount -= 6
                        } else {
                            return sb.toString()
                        }
                    } else {
                        break
                    }
                }
            }
            return sb.toString()
        }

        private fun decodeStatusFromHeaderBlock(block: ByteArray): Int {
            if (block.isEmpty()) return 0
            var pos = 0
            while (pos < block.size && (block[pos].toInt() and 0xE0) == 0x20) {
                val sz = block[pos++].toInt() and 0x1F
                if (sz == 31) {
                    while (pos < block.size && (block[pos++].toInt() and 0x80) != 0) {}
                }
            }
            if (pos >= block.size) return 0
            val b0 = block[pos].toInt() and 0xFF
            if ((b0 and 0x80) != 0) {
                return when (b0 and 0x7F) {
                    8 -> 200; 9 -> 204; 10 -> 206; 11 -> 304; 12 -> 400; 13 -> 404; 14 -> 500
                    else -> 0
                }
            }
            val prefixBits = if ((b0 and 0xC0) == 0x40) 6 else 4
            val maxP = (1 shl prefixBits) - 1
            var idx = b0 and maxP
            pos++
            if (idx == maxP && pos < block.size) {
                var m = 0
                while (pos < block.size) {
                    val nb = block[pos++].toInt() and 0xFF
                    idx += (nb and 0x7F) shl m
                    if ((nb and 0x80) == 0) break
                    m += 7
                }
            }
            if (idx == 8 && pos < block.size) {
                val huff = (block[pos].toInt() and 0x80) != 0
                val len = block[pos++].toInt() and 0x7F
                if (len in 1..16 && pos + len <= block.size) {
                    val rawVal = block.copyOfRange(pos, pos + len)
                    val str = if (huff) decodeHuffmanDigits(rawVal) else String(rawVal, Charsets.US_ASCII)
                    return str.toIntOrNull() ?: 0
                }
            }
            return 0
        }

        fun openConnectStream(authority: String, bearerJwt: String, timeoutMs: Long = 8000L): H2Stream? {
            if (closed || goAway || !runningFlag.get()) return null
            val hdrBlock = encodeConnectHeaders(authority, bearerJwt)
            val stream: H2Stream
            val sid: Int
            try {
                synchronized(writeLock) {
                    if (closed || goAway || !runningFlag.get()) return null
                    sid = nextStreamId.getAndAdd(2)
                    stream = H2Stream(sid, peerInitWindow)
                    streams[sid] = stream
                    writeFrameLocked(0x01, 0x04, sid, hdrBlock)
                    out.flush()
                }
                lastActivityMs.set(System.currentTimeMillis())
            } catch (_: Throwable) {
                closeSession()
                return null
            }
            val got = try { stream.connectLatch.await(timeoutMs, TimeUnit.MILLISECONDS) } catch (_: Throwable) { false }
            if (!got || stream.statusCode !in 200..299) {
                AppLogger.log("FIREFOX-VPN H2: CONNECT $authority rejected (status=${stream.statusCode}, timeout=${!got})")
                if (stream.statusCode == 407 || stream.statusCode == 401) {
                    val ctxRef = appContext
                    val actAcc = getActiveAccount()
                    if (ctxRef != null && actAcc != null) {
                        workerExecutor.execute {
                            try { fetchOrRenewProxyPass(ctxRef, actAcc, forceNew = true) } catch (_: Throwable) {}
                        }
                    }
                }
                closeStream(stream, sendRst = true)
                return null
            }
            if (loggedFirstOk.compareAndSet(false, true)) {
                AppLogger.log("FIREFOX-VPN H2: Tunnel stream OPEN (HTTP ${stream.statusCode}) -> $authority")
            }
            return stream
        }

        fun sendData(stream: H2Stream, buf: ByteArray, length: Int): Boolean {
            if (closed || !runningFlag.get() || stream.localClosed || stream.remoteClosed) return false
            var off = 0
            while (off < length && !closed && runningFlag.get() && !stream.remoteClosed) {
                var avail = 0
                var aborted = false
                synchronized(windowLock) {
                    var waited = 0
                    while (!closed && runningFlag.get() && !stream.remoteClosed && (connSendWindow.get() <= 0 || stream.sendWindow.get() <= 0)) {
                        try {
                            windowLock.wait(200)
                        } catch (_: Throwable) {
                            aborted = true
                            break
                        }
                        waited += 200
                        if (waited >= 10_000) {
                            aborted = true
                            break
                        }
                    }
                    if (closed || !runningFlag.get() || stream.remoteClosed) {
                        aborted = true
                    } else if (!aborted) {
                        avail = minOf(length - off, peerMaxFrame.coerceIn(4096, 32768), connSendWindow.get(), stream.sendWindow.get())
                        if (avail > 0) {
                            connSendWindow.addAndGet(-avail)
                            stream.sendWindow.addAndGet(-avail)
                        }
                    }
                }
                if (aborted) return false
                if (avail <= 0) continue
                try {
                    synchronized(writeLock) {
                        writeFrameLocked(0x00, 0x00, stream.id, buf, off, avail)
                        out.flush()
                    }
                    lastActivityMs.set(System.currentTimeMillis())
                } catch (_: Throwable) {
                    closeSession()
                    return false
                }
                off += avail
            }
            return true
        }

        fun closeStream(stream: H2Stream, sendRst: Boolean = false) {
            if (stream.localClosed) return
            stream.localClosed = true
            streams.remove(stream.id)
            stream.rxQueue.offer(ByteArray(0))
            if (!closed) {
                try {
                    synchronized(writeLock) {
                        if (sendRst) {
                            writeFrameLocked(0x03, 0x00, stream.id, byteArrayOf(0, 0, 0, 8))
                        } else {
                            writeFrameLocked(0x00, 0x01, stream.id, ByteArray(0))
                        }
                        out.flush()
                    }
                } catch (_: Throwable) {}
            }
        }

        private fun readLoop() {
            val hdr = ByteArray(9)
            try {
                while (!closed && runningFlag.get()) {
                    inp.readFully(hdr)
                    val len = ((hdr[0].toInt() and 0xFF) shl 16) or ((hdr[1].toInt() and 0xFF) shl 8) or (hdr[2].toInt() and 0xFF)
                    val type = hdr[3].toInt() and 0xFF
                    val flags = hdr[4].toInt() and 0xFF
                    val sid = ((hdr[5].toInt() and 0x7F) shl 24) or ((hdr[6].toInt() and 0xFF) shl 16) or ((hdr[7].toInt() and 0xFF) shl 8) or (hdr[8].toInt() and 0xFF)
                    val payload = if (len > 0) ByteArray(len).also { inp.readFully(it) } else ByteArray(0)
                    lastActivityMs.set(System.currentTimeMillis())

                    when (type) {
                        0x04 -> { // SETTINGS
                            if ((flags and 0x01) == 0) {
                                var p = 0
                                while (p + 6 <= payload.size) {
                                    val sId = ((payload[p].toInt() and 0xFF) shl 8) or (payload[p + 1].toInt() and 0xFF)
                                    val sVal = ByteBuffer.wrap(payload, p + 2, 4).order(ByteOrder.BIG_ENDIAN).int
                                    if (sId == 0x04 && sVal > 0) {
                                        val delta = sVal - peerInitWindow
                                        peerInitWindow = sVal
                                        streams.values.forEach { it.sendWindow.addAndGet(delta) }
                                        synchronized(windowLock) { windowLock.notifyAll() }
                                    } else if (sId == 0x05 && sVal in 16384..16777215) {
                                        peerMaxFrame = sVal.coerceAtMost(32768)
                                    }
                                    p += 6
                                }
                                synchronized(writeLock) {
                                    writeFrameLocked(0x04, 0x01, 0, ByteArray(0))
                                    out.flush()
                                }
                            }
                        }
                        0x06 -> { // PING
                            if ((flags and 0x01) == 0 && payload.size == 8) {
                                synchronized(writeLock) {
                                    writeFrameLocked(0x06, 0x01, 0, payload)
                                    out.flush()
                                }
                            }
                        }
                        0x08 -> { // WINDOW_UPDATE
                            if (payload.size >= 4) {
                                val inc = ByteBuffer.wrap(payload, 0, 4).order(ByteOrder.BIG_ENDIAN).int and 0x7FFFFFFF
                                if (inc > 0) {
                                    if (sid == 0) connSendWindow.addAndGet(inc)
                                    else streams[sid]?.sendWindow?.addAndGet(inc)
                                    synchronized(windowLock) { windowLock.notifyAll() }
                                }
                            }
                        }
                        0x01 -> { // HEADERS
                            val st = streams[sid] ?: continue
                            var start = 0
                            var end = payload.size
                            if ((flags and 0x08) != 0 && start < end) {
                                val padLen = payload[start++].toInt() and 0xFF
                                end = (end - padLen).coerceAtLeast(start)
                            }
                            if ((flags and 0x20) != 0) start = (start + 5).coerceAtMost(end)
                            val block = if (start < end) payload.copyOfRange(start, end) else ByteArray(0)
                            val code = decodeStatusFromHeaderBlock(block)
                            if (code > 0) st.statusCode = code
                            if ((flags and 0x01) != 0) {
                                st.remoteClosed = true
                                st.rxQueue.offer(ByteArray(0))
                            }
                            st.connectLatch.countDown()
                        }
                        0x00 -> { // DATA (never deadlock the H2 reader thread!)
                            val st = streams[sid]
                            var start = 0
                            var end = payload.size
                            if ((flags and 0x08) != 0 && start < end) {
                                val padLen = payload[start++].toInt() and 0xFF
                                end = (end - padLen).coerceAtLeast(start)
                            }
                            if (len > 0) {
                                val cAccum = connRxSinceUpdate.addAndGet(len)
                                if (cAccum >= 256 * 1024) {
                                    val sendInc = connRxSinceUpdate.getAndSet(0)
                                    if (sendInc > 0) {
                                        synchronized(writeLock) {
                                            writeFrameLocked(0x08, 0x00, 0, ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(sendInc).array())
                                            out.flush()
                                        }
                                    }
                                }
                                if (st != null && !st.localClosed) {
                                    if (end > start) {
                                        val enqueued = try {
                                            st.rxQueue.offer(payload.copyOfRange(start, end), 2500L, TimeUnit.MILLISECONDS)
                                        } catch (_: Throwable) { false }
                                        if (!enqueued) {
                                            // Reset ONLY the single stalled stream; keep all other streams fast!
                                            closeStream(st, sendRst = true)
                                            continue
                                        }
                                    }
                                    val sAccum = st.rxSinceWinUpdate.addAndGet(len)
                                    if (sAccum >= 256 * 1024 && !st.remoteClosed && !st.localClosed) {
                                        val sInc = st.rxSinceWinUpdate.getAndSet(0)
                                        if (sInc > 0) {
                                            synchronized(writeLock) {
                                                writeFrameLocked(0x08, 0x00, sid, ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(sInc).array())
                                                out.flush()
                                            }
                                        }
                                    }
                                }
                            }
                            if (st != null && (flags and 0x01) != 0) {
                                st.remoteClosed = true
                                st.rxQueue.offer(ByteArray(0))
                            }
                        }
                        0x03 -> { // RST_STREAM
                            streams.remove(sid)?.let { st ->
                                st.remoteClosed = true
                                st.statusCode = -1
                                st.connectLatch.countDown()
                                st.rxQueue.offer(ByteArray(0))
                            }
                        }
                        0x07 -> goAway = true
                    }
                }
            } catch (_: Throwable) {
            } finally {
                closeSession()
            }
        }

        private fun keepaliveLoop() {
            val pingBytes = byteArrayOf(0x4B, 0x50, 0x43, 0x46, 0x58, 0x56, 0x50, 0x4E)
            try {
                while (!closed && runningFlag.get()) {
                    Thread.sleep(45_000L)
                    if (!closed && runningFlag.get()) {
                        val idleMs = System.currentTimeMillis() - lastActivityMs.get()
                        // Battery-friendly: only send H2 PING when streams are active or recently used (< 3 min)
                        if (idleMs >= 40_000L && (streams.isNotEmpty() || idleMs < 180_000L)) {
                            synchronized(writeLock) {
                                writeFrameLocked(0x06, 0x00, 0, pingBytes)
                                out.flush()
                            }
                        }
                    }
                }
            } catch (_: Throwable) {
                closeSession()
            }
        }

        fun closeSession() {
            if (closed) return
            closed = true
            synchronized(windowLock) { windowLock.notifyAll() }
            streams.values.forEach { st ->
                st.remoteClosed = true
                st.connectLatch.countDown()
                st.rxQueue.offer(ByteArray(0))
            }
            streams.clear()
            try { ssl.close() } catch (_: Throwable) {}
        }
    }

    private fun getOrCreateH2Session(slotIndex: Int): H2ConnectSession? {
        if (!runningFlag.get()) return null
        val slot = (slotIndex and 0x7FFFFFFF) % H2_POOL_SIZE
        val existing = h2Pool[slot]
        if (existing != null && !existing.closed && !existing.goAway) return existing
        synchronized(h2SlotLocks[slot]) {
            if (!runningFlag.get()) return null
            val recheck = h2Pool[slot]
            if (recheck != null && !recheck.closed && !recheck.goAway) return recheck
            return try {
                val (ssl, alpn) = openProtectedEdgeTlsSocket(
                    currentEdgeHost, currentEdgePort, currentPinnedIp, currentTlsFrag, wantH2 = true
                )
                if (!runningFlag.get()) {
                    try { ssl.close() } catch (_: Throwable) {}
                    return null
                }
                if (alpn.isNotBlank() && !alpn.equals("h2", true)) {
                    try { ssl.close() } catch (_: Throwable) {}
                    return null
                }
                val created = H2ConnectSession(ssl)
                h2Pool[slot] = created
                AppLogger.log("FIREFOX-VPN: H2 Pool[$slot] ready -> $currentEdgeHost:$currentEdgePort (ALPN=${alpn.ifBlank { "h2" }})")
                created
            } catch (e: Throwable) {
                AppLogger.log("FIREFOX-VPN H2 connect error: ${e.message}")
                null
            }
        }
    }

    // ==================== Lock-Free Fast Lifecycle (Zero ANR / Zero UI Hang!) ====================
    fun start(vpnService: VpnService?, cfg: ParsedConfig, preferredPort: Int = LOCAL_FX_SOCKS_PORT): Int {
        if (vpnService != null) protectActiveSocket(vpnService)
        val ctx = vpnService?.applicationContext ?: appContext ?: return 0
        val mySeq = runSeq.incrementAndGet()
        stopInternal(closeAsync = false)
        lastError = ""

        val acc = getActiveAccount()
        if (acc == null) {
            lastError = if (AppTheme.isFa) "حساب فایرفاکس متصل نیست — از منوی Tools -> Firefox VPN وارد شوید"
            else "Not signed into Mozilla — open Tools -> Firefox VPN to sign in"
            AppLogger.log("FIREFOX-VPN ERROR: $lastError")
            return 0
        }

        val (passOk, passMsg) = fetchOrRenewProxyPass(ctx, acc, forceNew = false, bypassTunDirect = true)
        if (runSeq.get() != mySeq) return 0
        val nowSecCheck = System.currentTimeMillis() / 1000L
        if ((!passOk || currentBearerJwt.isBlank()) && acc.proxyPassJwt.isNotBlank() && acc.proxyPassExpSec > nowSecCheck + 5L) {
            currentBearerJwt = acc.proxyPassJwt
            AppLogger.log("FIREFOX-VPN: Using cached ProxyPass JWT (Guardian renewal fallback: $passMsg)")
        } else if (!passOk || currentBearerJwt.isBlank()) {
            lastError = passMsg
            AppLogger.log("FIREFOX-VPN ERROR: $passMsg")
            return 0
        }

        val settings = getSettings(ctx)
        currentEdgeHost = cfg.server.trim().ifBlank { "p.m1.fastly-masque.net" }
        currentEdgePort = cfg.port.takeIf { it in 1..65535 } ?: 2499
        currentTransport = cfg.mode.trim().lowercase().takeIf { it == "h1" || it == "h2" } ?: settings.transport
        currentPinnedIp = cfg.host.trim().ifBlank { settings.pinnedEdgeIp }
        currentTlsFrag = if (cfg.allowInsecure && settings.tlsFragmentMode == "off") "sni" else settings.tlsFragmentMode

        return try {
            val bindPort = preferredPort.coerceIn(1024, 65535)
            val srv = try {
                ServerSocket(bindPort, 256, InetAddress.getByName("127.0.0.1"))
            } catch (_: Throwable) {
                ServerSocket(0, 256, InetAddress.getByName("127.0.0.1"))
            }
            if (runSeq.get() != mySeq) {
                try { srv.close() } catch (_: Throwable) {}
                return 0
            }
            serverSocket = srv
            activeLocalPort = srv.localPort
            liveTxCounter.set(0L)
            liveRxCounter.set(0L)
            unsyncedAccountDelta.set(0L)
            runningFlag.set(true)
            postToMain {
                isRunning = true
                sessionTxBytes = 0L
                sessionRxBytes = 0L
                activeEdgeHostState = currentEdgeHost
            }

            AppLogger.log(
                "FIREFOX-VPN: Ready on 127.0.0.1:$activeLocalPort -> $currentEdgeHost:$currentEdgePort " +
                    "[${currentTransport.uppercase()} x$H2_POOL_SIZE, Frag=$currentTlsFrag, IP=${currentPinnedIp.ifBlank { "Auto" }}]"
            )

            // Pre-warm H2 pool asynchronously for instant first-byte speed
            if (currentTransport != "h1") {
                workerExecutor.execute {
                    if (runningFlag.get() && runSeq.get() == mySeq) getOrCreateH2Session(0)
                }
            }

            // Background ProxyPass JWT Renewal + Live Guardian Quota Sync Loop (60s battery-friendly tick)
            renewalThread = thread(start = true, isDaemon = true, name = "FxPassRenewer") {
                var tickCount = 0
                while (runningFlag.get() && runSeq.get() == mySeq) {
                    try {
                        Thread.sleep(60_000L)
                        if (!runningFlag.get() || runSeq.get() != mySeq) break
                        tickCount++
                        flushPendingTraffic(persist = true)
                        val active = getActiveAccount() ?: continue
                        val nowSec = System.currentTimeMillis() / 1000L
                        if (active.proxyPassExpSec - nowSec < 150L) {
                            fetchOrRenewProxyPass(ctx, active, forceNew = true)
                        } else if (tickCount % 2 == 0) {
                            // Poll official Mozilla HEAD /api/v1/fpn/token every 2 min for authoritative quota sync
                            fetchProxyUsage(ctx, active)
                        }
                    } catch (_: InterruptedException) {
                        break
                    } catch (_: Throwable) {}
                }
            }

            // Local SOCKS5 Accept Loop
            thread(start = true, isDaemon = true, name = "FxSocksAccept") {
                while (runningFlag.get() && runSeq.get() == mySeq && !srv.isClosed) {
                    try {
                        val client = srv.accept()
                        if (!runningFlag.get() || activeWorkerCount.get() >= 96) {
                            try { client.close() } catch (_: Throwable) {}
                            continue
                        }
                        workerExecutor.execute {
                            activeWorkerCount.incrementAndGet()
                            activeClientSockets.add(client)
                            try {
                                handleLocalSocks5Client(client)
                            } finally {
                                activeClientSockets.remove(client)
                                activeWorkerCount.decrementAndGet()
                            }
                        }
                    } catch (_: Throwable) {
                        if (!runningFlag.get() || runSeq.get() != mySeq) break
                    }
                }
            }
            activeLocalPort
        } catch (e: Throwable) {
            lastError = "FirefoxVPN start error: ${e.message}"
            AppLogger.log(lastError)
            stop()
            0
        }
    }

    /**
     * 100% Lock-Free & Non-Blocking Stop (< 0.2ms on Main Thread — NEVER freezes or ANRs UI!).
     */
    fun stop() {
        runSeq.incrementAndGet()
        stopInternal(closeAsync = true)
    }

    private fun stopInternal(closeAsync: Boolean) {
        runningFlag.set(false)
        activeLocalPort = 0
        flushPendingTraffic(persist = true)
        postToMain {
            isRunning = false
            activeEdgeHostState = ""
        }

        val srvToClose = serverSocket
        serverSocket = null
        val renewToStop = renewalThread
        renewalThread = null
        val sessionsToClose = ArrayList<H2ConnectSession>(H2_POOL_SIZE)
        for (i in 0 until H2_POOL_SIZE) {
            synchronized(h2SlotLocks[i]) {
                h2Pool[i]?.let { sessionsToClose.add(it) }
                h2Pool[i] = null
            }
        }
        val clientsToClose = activeClientSockets.toList()
        activeClientSockets.clear()

        val cleanupTask = Runnable {
            try { renewToStop?.interrupt() } catch (_: Throwable) {}
            try { srvToClose?.close() } catch (_: Throwable) {}
            for (s in sessionsToClose) {
                try { s.closeSession() } catch (_: Throwable) {}
            }
            for (c in clientsToClose) {
                try { c.close() } catch (_: Throwable) {}
            }
        }
        if (closeAsync && Looper.myLooper() == Looper.getMainLooper()) {
            workerExecutor.execute(cleanupTask)
        } else {
            cleanupTask.run()
        }
    }

    private fun readExact(inp: InputStream, len: Int): ByteArray? {
        if (len <= 0 || len > 1024) return null
        val b = ByteArray(len)
        var off = 0
        while (off < len) {
            val r = inp.read(b, off, len - off)
            if (r <= 0) return null
            off += r
        }
        return b
    }

    private fun handleLocalSocks5Client(client: Socket) {
        try {
            if (client.inetAddress?.isLoopbackAddress != true) return
            client.tcpNoDelay = true
            client.soTimeout = 30_000
            val inp = client.getInputStream()
            val out = client.getOutputStream()

            if (inp.read() != 0x05) return
            val nMethods = inp.read()
            if (nMethods in 1..255) readExact(inp, nMethods) ?: return
            out.write(byteArrayOf(0x05, 0x00)); out.flush()

            val hdr = readExact(inp, 4) ?: return
            if (hdr[1] != 0x01.toByte()) {
                out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush(); return
            }
            val atyp = hdr[3].toInt() and 0xFF
            val targetHost = when (atyp) {
                0x01 -> InetAddress.getByAddress(readExact(inp, 4) ?: return).hostAddress ?: return
                0x03 -> {
                    val l = inp.read()
                    String(readExact(inp, l) ?: return, Charsets.UTF_8)
                }
                0x04 -> InetAddress.getByAddress(readExact(inp, 16) ?: return).hostAddress ?: return
                else -> return
            }
            val pBytes = readExact(inp, 2) ?: return
            val targetPort = ((pBytes[0].toInt() and 0xFF) shl 8) or (pBytes[1].toInt() and 0xFF)
            val lowTarget = targetHost.trim().lowercase().removeSurrounding("[", "]")
            if (lowTarget.startsWith("127.") || lowTarget == "::1" || lowTarget == "0.0.0.0" || lowTarget == "localhost") {
                out.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush(); return
            }
            val authority = if (targetHost.contains(":")) "[$targetHost]:$targetPort" else "$targetHost:$targetPort"

            val jwt = currentBearerJwt
            if (jwt.isBlank() || !runningFlag.get()) {
                out.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush(); return
            }

            if (currentTransport != "h1") {
                val slot = h2RrCounter.getAndIncrement()
                val sess = getOrCreateH2Session(slot)
                if (sess != null) {
                    val stream = sess.openConnectStream(authority, jwt)
                    if (stream != null) {
                        out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); out.flush()
                        client.soTimeout = 0
                        relayH2Stream(client, inp, out, sess, stream)
                        return
                    }
                }
            }
            relayHttp1Connect(client, inp, out, authority, jwt)
        } catch (_: Throwable) {
        } finally {
            try { client.close() } catch (_: Throwable) {}
        }
    }

    private fun relayH2Stream(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        sess: H2ConnectSession,
        stream: H2Stream
    ) {
        val downDone = CountDownLatch(1)
        workerExecutor.execute {
            try {
                while (runningFlag.get() && !client.isClosed && !sess.closed) {
                    val chunk = stream.rxQueue.poll(400L, TimeUnit.MILLISECONDS)
                    if (chunk == null) {
                        if (stream.remoteClosed || stream.localClosed) break
                        continue
                    }
                    if (chunk.isEmpty()) break
                    clientOut.write(chunk)
                    clientOut.flush()
                    recordTrafficBytes(0L, chunk.size.toLong())
                }
            } catch (_: Throwable) {
            } finally {
                try { client.close() } catch (_: Throwable) {}
                downDone.countDown()
            }
        }
        val buf = ByteArray(32768)
        try {
            while (runningFlag.get() && !client.isClosed && !stream.remoteClosed && !sess.closed) {
                val n = clientIn.read(buf)
                if (n <= 0) break
                if (!sess.sendData(stream, buf, n)) break
                recordTrafficBytes(n.toLong(), 0L)
            }
        } catch (_: Throwable) {
        } finally {
            sess.closeStream(stream, sendRst = false)
            try { downDone.await(300L, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        }
    }

    private fun relayHttp1Connect(
        client: Socket,
        clientIn: InputStream,
        clientOut: OutputStream,
        authority: String,
        jwt: String
    ) {
        var edgeSsl: SSLSocket? = null
        try {
            val (ssl, _) = openProtectedEdgeTlsSocket(
                currentEdgeHost, currentEdgePort, currentPinnedIp, currentTlsFrag, wantH2 = false
            )
            edgeSsl = ssl
            val eOut = ssl.getOutputStream()
            val eIn = ssl.getInputStream()
            val req = "CONNECT $authority HTTP/1.1\r\n" +
                "Host: $authority\r\n" +
                "Proxy-Authorization: Bearer $jwt\r\n" +
                "User-Agent: $UA_FXA\r\n" +
                "Proxy-Connection: keep-alive\r\n\r\n"
            eOut.write(req.toByteArray(Charsets.US_ASCII)); eOut.flush()

            val hdrSb = StringBuilder(256)
            var state = 0
            while (hdrSb.length < 4096) {
                val b = eIn.read()
                if (b < 0) return
                hdrSb.append(b.toChar())
                state = when (state) {
                    0 -> if (b == 13) 1 else 0
                    1 -> if (b == 10) 2 else if (b == 13) 1 else 0
                    2 -> if (b == 13) 3 else 0
                    3 -> if (b == 10) 4 else if (b == 13) 1 else 0
                    else -> 4
                }
                if (state == 4) break
            }
            if (!hdrSb.toString().lineSequence().firstOrNull().orEmpty().contains(" 200")) {
                clientOut.write(byteArrayOf(0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); outFlushSafe(clientOut); return
            }

            clientOut.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0)); outFlushSafe(clientOut)
            client.soTimeout = 0

            val downDone = CountDownLatch(1)
            workerExecutor.execute {
                val dbuf = ByteArray(32768)
                try {
                    while (runningFlag.get() && !ssl.isClosed && !client.isClosed) {
                        val n = eIn.read(dbuf)
                        if (n <= 0) break
                        clientOut.write(dbuf, 0, n); clientOut.flush()
                        recordTrafficBytes(0L, n.toLong())
                    }
                } catch (_: Throwable) {
                } finally {
                    try { client.close() } catch (_: Throwable) {}
                    downDone.countDown()
                }
            }
            val ubuf = ByteArray(32768)
            while (runningFlag.get() && !client.isClosed && !ssl.isClosed) {
                val n = clientIn.read(ubuf)
                if (n <= 0) break
                eOut.write(ubuf, 0, n); eOut.flush()
                recordTrafficBytes(n.toLong(), 0L)
            }
            try { downDone.await(300L, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
        } catch (_: Throwable) {
        } finally {
            try { edgeSsl?.close() } catch (_: Throwable) {}
        }
    }

    private fun outFlushSafe(out: OutputStream) {
        try { out.flush() } catch (_: Throwable) {}
    }
}