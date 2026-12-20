package com.example.vpnclient.core

import android.app.AppOpsManager
import android.content.Context
import android.content.Intent
import android.location.Criteria
import android.location.Location
import android.location.LocationManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.example.vpnclient.utils.GeoIpHelper
import java.security.SecureRandom
import kotlin.math.cos
import kotlin.math.sin

data class GpsPresetCity(
    val countryCode: String,
    val cityName: String,
    val lat: Double,
    val lng: Double,
    val altitude: Double = 45.0
) {
    val flag: String get() = GeoIpHelper.countryCodeToEmoji(countryCode)
    val displayLabel: String get() = "$flag $cityName ($countryCode)"
}

enum class GpsMoveMode(val id: String, val speedMps: Float) {
    STATIC("static", 0f),
    WALK("walk", 1.4f),
    DRIVE("drive", 11.0f)
}

object GpsSpoofManager {
    private const val PREFS_GPS = "kpc_gps_spoof_prefs"
    private const val KEY_ENABLED = "gps_spoof_enabled"
    private const val KEY_AUTO_SYNC_VPN = "gps_auto_sync_vpn"
    private const val KEY_MICRO_DRIFT = "gps_micro_drift"
    private const val KEY_MOVE_MODE = "gps_move_mode"
    private const val KEY_LAT = "gps_lat"
    private const val KEY_LNG = "gps_lng"
    private const val KEY_ALT = "gps_alt"
    private const val KEY_ACC = "gps_acc"
    private const val KEY_LABEL = "gps_label"

    val PRESET_CITIES = listOf(
        GpsPresetCity("DE", "Frankfurt", 50.1109, 8.6821, 112.0),
        GpsPresetCity("NL", "Amsterdam", 52.3676, 4.9041, 2.0),
        GpsPresetCity("GB", "London", 51.5074, -0.1278, 11.0),
        GpsPresetCity("US", "New York", 40.7128, -74.0060, 10.0),
        GpsPresetCity("US", "Los Angeles", 34.0522, -118.2437, 89.0),
        GpsPresetCity("US", "San Francisco", 37.7749, -122.4194, 16.0),
        GpsPresetCity("FR", "Paris", 48.8566, 2.3522, 35.0),
        GpsPresetCity("TR", "Istanbul", 41.0082, 28.9784, 40.0),
        GpsPresetCity("AE", "Dubai", 25.2048, 55.2708, 5.0),
        GpsPresetCity("CH", "Zurich", 47.3769, 8.5417, 408.0),
        GpsPresetCity("AT", "Vienna", 48.2082, 16.3738, 171.0),
        GpsPresetCity("FI", "Helsinki", 60.1699, 24.9384, 17.0),
        GpsPresetCity("SE", "Stockholm", 59.3293, 18.0686, 28.0),
        GpsPresetCity("CA", "Toronto", 43.6532, -79.3832, 76.0),
        GpsPresetCity("SG", "Singapore", 1.3521, 103.8198, 15.0),
        GpsPresetCity("JP", "Tokyo", 35.6762, 139.6503, 40.0),
        GpsPresetCity("KR", "Seoul", 37.5665, 126.9780, 38.0),
        GpsPresetCity("AU", "Sydney", -33.8688, 151.2093, 19.0),
        GpsPresetCity("IT", "Milan", 45.4642, 9.1900, 122.0),
        GpsPresetCity("ES", "Madrid", 40.4168, -3.7038, 667.0),
        GpsPresetCity("PL", "Warsaw", 52.2297, 21.0122, 100.0),
        GpsPresetCity("RU", "Moscow", 55.7558, 37.6173, 156.0),
        GpsPresetCity("AM", "Yerevan", 40.1792, 44.4991, 989.0),
        GpsPresetCity("GE", "Tbilisi", 41.7151, 44.8271, 450.0),
        GpsPresetCity("OM", "Muscat", 23.5880, 58.3829, 69.0),
        GpsPresetCity("QA", "Doha", 25.2854, 51.5310, 10.0)
    )

    var isSpoofingActive by mutableStateOf(false)
        private set
    var activeLat by mutableDoubleStateOf(50.1109)
        private set
    var activeLng by mutableDoubleStateOf(8.6821)
        private set
    var activeAlt by mutableDoubleStateOf(112.0)
        private set
    var activeAccuracy by mutableFloatStateOf(4.2f)
        private set
    var activeLabel by mutableStateOf("Frankfurt (DE)")
        private set
    var lastErrorMsg by mutableStateOf("")
        private set

    private val random = SecureRandom()
    @Volatile private var workerThread: HandlerThread? = null
    @Volatile private var workerHandler: Handler? = null
    @Volatile private var currentBearingDeg: Float = 45f
    @Volatile private var registeredProviders: List<String> = emptyList()

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_GPS, Context.MODE_PRIVATE)

    fun loadState(context: Context) {
        val p = prefs(context)
        activeLat = java.lang.Double.longBitsToDouble(p.getLong(KEY_LAT, java.lang.Double.doubleToRawLongBits(50.1109)))
        activeLng = java.lang.Double.longBitsToDouble(p.getLong(KEY_LNG, java.lang.Double.doubleToRawLongBits(8.6821)))
        activeAlt = java.lang.Double.longBitsToDouble(p.getLong(KEY_ALT, java.lang.Double.doubleToRawLongBits(112.0)))
        activeAccuracy = p.getFloat(KEY_ACC, 4.2f).coerceIn(1f, 50f)
        activeLabel = p.getString(KEY_LABEL, "Frankfurt (DE)") ?: "Frankfurt (DE)"
    }

    fun isEnabledPref(context: Context): Boolean = prefs(context).getBoolean(KEY_ENABLED, false)
    fun isAutoSyncVpn(context: Context): Boolean = prefs(context).getBoolean(KEY_AUTO_SYNC_VPN, true)
    fun isMicroDriftEnabled(context: Context): Boolean = prefs(context).getBoolean(KEY_MICRO_DRIFT, true)
    fun getMoveMode(context: Context): GpsMoveMode {
        val id = prefs(context).getString(KEY_MOVE_MODE, GpsMoveMode.STATIC.id) ?: GpsMoveMode.STATIC.id
        return GpsMoveMode.values().firstOrNull { it.id == id } ?: GpsMoveMode.STATIC
    }

    fun setAutoSyncVpn(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_AUTO_SYNC_VPN, enabled).apply()
    }

    fun setMicroDriftEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_MICRO_DRIFT, enabled).apply()
    }

    fun setMoveMode(context: Context, mode: GpsMoveMode) {
        prefs(context).edit().putString(KEY_MOVE_MODE, mode.id).apply()
    }

    fun updateTargetLocation(
        context: Context,
        lat: Double,
        lng: Double,
        alt: Double = activeAlt,
        acc: Float = activeAccuracy,
        label: String = activeLabel
    ) {
        val safeLat = lat.coerceIn(-89.999, 89.999)
        val safeLng = lng.coerceIn(-179.999, 179.999)
        val safeAlt = alt.coerceIn(-400.0, 9000.0)
        val safeAcc = acc.coerceIn(1f, 50f)
        activeLat = safeLat
        activeLng = safeLng
        activeAlt = safeAlt
        activeAccuracy = safeAcc
        activeLabel = label.ifBlank { String.format(java.util.Locale.US, "%.4f, %.4f", safeLat, safeLng) }
        prefs(context).edit()
            .putLong(KEY_LAT, java.lang.Double.doubleToRawLongBits(safeLat))
            .putLong(KEY_LNG, java.lang.Double.doubleToRawLongBits(safeLng))
            .putLong(KEY_ALT, java.lang.Double.doubleToRawLongBits(safeAlt))
            .putFloat(KEY_ACC, safeAcc)
            .putString(KEY_LABEL, activeLabel)
            .apply()
    }

    fun isMockLocationAppSelected(context: Context): Boolean {
        return try {
            val appOps = context.applicationContext.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
            if (appOps != null) {
                val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_MOCK_LOCATION, Process.myUid(), context.packageName)
                } else {
                    @Suppress("DEPRECATION")
                    appOps.checkOpNoThrow(AppOpsManager.OPSTR_MOCK_LOCATION, Process.myUid(), context.packageName)
                }
                mode == AppOpsManager.MODE_ALLOWED
            } else false
        } catch (_: Throwable) {
            false
        }
    }

    fun openDeveloperOptions(context: Context) {
        try {
            val intent = Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
        } catch (_: Throwable) {
            try {
                context.startActivity(Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } catch (_: Throwable) {}
        }
    }

    private fun registerTestProviderCompat(lm: LocationManager, providerName: String): Boolean {
        return try {
            try { lm.removeTestProvider(providerName) } catch (_: Throwable) {}
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val props = android.location.provider.ProviderProperties.Builder()
                    .setHasNetworkRequirement(false)
                    .setHasSatelliteRequirement(providerName == LocationManager.GPS_PROVIDER)
                    .setHasCellRequirement(false)
                    .setHasMonetaryCost(false)
                    .setHasAltitudeSupport(true)
                    .setHasSpeedSupport(true)
                    .setHasBearingSupport(true)
                    .setPowerUsage(android.location.provider.ProviderProperties.POWER_USAGE_LOW)
                    .setAccuracy(android.location.provider.ProviderProperties.ACCURACY_FINE)
                    .build()
                lm.addTestProvider(providerName, props)
            } else {
                @Suppress("DEPRECATION")
                lm.addTestProvider(
                    providerName,
                    false, false, false, false,
                    true, true, true,
                    Criteria.POWER_LOW,
                    Criteria.ACCURACY_FINE
                )
            }
            lm.setTestProviderEnabled(providerName, true)
            true
        } catch (_: SecurityException) {
            false
        } catch (_: Throwable) {
            false
        }
    }

    @Synchronized
    fun start(context: Context): Pair<Boolean, String> {
        val ctx = context.applicationContext
        loadState(ctx)
        val lm = ctx.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
            ?: return false to "LocationManager unavailable"

        val candidates = buildList {
            add(LocationManager.GPS_PROVIDER)
            add(LocationManager.NETWORK_PROVIDER)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                add(LocationManager.FUSED_PROVIDER)
            }
        }
        val activeList = mutableListOf<String>()
        for (pName in candidates) {
            if (registerTestProviderCompat(lm, pName)) {
                activeList.add(pName)
            }
        }

        if (activeList.isEmpty()) {
            isSpoofingActive = false
            prefs(ctx).edit().putBoolean(KEY_ENABLED, false).apply()
            val isFa = com.example.vpnclient.ui.AppTheme.isFa
            val err = if (isFa) {
                "\u26a0 \u0627\u0628\u062a\u062f\u0627 \u062f\u0631 Developer Options \u06af\u0632\u06cc\u0646\u0647 Select mock location app \u0631\u0627 \u0631\u0648\u06cc KeepConnect Pro \u0642\u0631\u0627\u0631 \u062f\u0647\u06cc\u062f"
            } else {
                "\u26a0 Select 'KeepConnect Pro' in Android Developer Options -> Select mock location app"
            }
            lastErrorMsg = err
            AppLogger.log("GPS SPOOF: Mock Location permission not granted in Developer Options")
            return false to err
        }

        stopInternal(ctx, removeProviders = false)
        registeredProviders = activeList
        isSpoofingActive = true
        lastErrorMsg = ""
        prefs(ctx).edit().putBoolean(KEY_ENABLED, true).apply()

        val ht = HandlerThread("KpcGpsSpoofThread").apply { start() }
        val handler = Handler(ht.looper)
        workerThread = ht
        workerHandler = handler

        val pm = ctx.getSystemService(Context.POWER_SERVICE) as? android.os.PowerManager
        val mainHandler = Handler(android.os.Looper.getMainLooper())
        var curLat = activeLat
        var curLng = activeLng
        val curAlt = activeAlt
        val curAcc = activeAccuracy
        val pushTask = object : Runnable {
            override fun run() {
                if (!isSpoofingActive) return
                try {
                    val moveMode = getMoveMode(ctx)
                    if (moveMode != GpsMoveMode.STATIC) {
                        val stepMeters = moveMode.speedMps.toDouble()
                        currentBearingDeg = (currentBearingDeg + (random.nextFloat() * 14f - 7f) + 360f) % 360f
                        val rad = Math.toRadians(currentBearingDeg.toDouble())
                        val dLat = (stepMeters * cos(rad)) / 111_111.0
                        val dLng = (stepMeters * sin(rad)) / (111_111.0 * cos(Math.toRadians(curLat)).coerceAtLeast(0.1))
                        curLat = (curLat + dLat).coerceIn(-89.999, 89.999)
                        curLng = (curLng + dLng).coerceIn(-179.999, 179.999)
                        val uiLat = curLat
                        val uiLng = curLng
                        mainHandler.post {
                            activeLat = uiLat
                            activeLng = uiLng
                        }
                    }

                    val driftOn = isMicroDriftEnabled(ctx)
                    val jLat = if (driftOn) (random.nextDouble() - 0.5) * 0.00003 else 0.0
                    val jLng = if (driftOn) (random.nextDouble() - 0.5) * 0.00003 else 0.0
                    val jAlt = if (driftOn) (random.nextDouble() - 0.5) * 1.4 else 0.0
                    val jAcc = (curAcc + if (driftOn) (random.nextFloat() * 1.2f - 0.6f) else 0f).coerceIn(1.2f, 50f)

                    val nowMs = System.currentTimeMillis()
                    val nowNanos = SystemClock.elapsedRealtimeNanos()
                    val extras = Bundle().apply { putInt("satellites", 10 + random.nextInt(5)) }

                    for (prov in registeredProviders) {
                        val loc = Location(prov).apply {
                            latitude = curLat + jLat
                            longitude = curLng + jLng
                            altitude = curAlt + jAlt
                            accuracy = jAcc
                            speed = if (moveMode == GpsMoveMode.STATIC) 0f else moveMode.speedMps
                            bearing = currentBearingDeg
                            time = nowMs
                            elapsedRealtimeNanos = nowNanos
                            this.extras = extras
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                verticalAccuracyMeters = 3.2f
                                speedAccuracyMetersPerSecond = 0.4f
                                bearingAccuracyDegrees = 4.5f
                            }
                        }
                        try {
                            lm.setTestProviderLocation(prov, loc)
                        } catch (se: SecurityException) {
                            throw se
                        } catch (_: Throwable) {}
                    }
                } catch (e: SecurityException) {
                    mainHandler.post {
                        lastErrorMsg = "Mock permission revoked"
                        stop(ctx)
                    }
                    return
                } catch (_: Throwable) {}
                val isScreenOn = pm?.isInteractive ?: true
                val nextDelayMs = when {
                    !isScreenOn -> 6000L
                    getMoveMode(ctx) == GpsMoveMode.STATIC -> 2500L
                    else -> 1000L
                }
                handler.postDelayed(this, nextDelayMs)
            }
        }
        handler.post(pushTask)
        AppLogger.log("GPS SPOOF ACTIVE: $activeLabel (${String.format(java.util.Locale.US, "%.4f, %.4f", activeLat, activeLng)}) on ${activeList.joinToString(",")}")
        val okMsg = if (com.example.vpnclient.ui.AppTheme.isFa) {
            "\u2713 \u062c\u0639\u0644 \u0645\u0648\u0642\u0639\u06cc\u062a GPS \u0641\u0639\u0627\u0644 \u0634\u062f: $activeLabel"
        } else {
            "\u2713 GPS Spoofing Active: $activeLabel"
        }
        return true to okMsg
    }

    private fun stopInternal(context: Context, removeProviders: Boolean) {
        try { workerHandler?.removeCallbacksAndMessages(null) } catch (_: Throwable) {}
        try { workerThread?.quitSafely() } catch (_: Throwable) {}
        workerHandler = null
        workerThread = null
        if (removeProviders) {
            val lm = context.applicationContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
            if (lm != null) {
                val all = (registeredProviders + listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER)).distinct()
                for (p in all) {
                    try { lm.removeTestProvider(p) } catch (_: Throwable) {}
                }
            }
            registeredProviders = emptyList()
        }
    }

    @Synchronized
    fun stop(context: Context) {
        val ctx = context.applicationContext
        isSpoofingActive = false
        prefs(ctx).edit().putBoolean(KEY_ENABLED, false).apply()
        stopInternal(ctx, removeProviders = true)
        AppLogger.log("GPS SPOOF: Stopped and restored real GNSS providers")
    }

    fun onVpnLocationUpdated(context: Context, countryCode: String, cityName: String, lat: Double?, lng: Double?) {
        val ctx = context.applicationContext
        if (!isSpoofingActive && !isEnabledPref(ctx)) return
        if (!isAutoSyncVpn(ctx)) return
        val cc = countryCode.trim().uppercase()
        if (lat != null && lng != null && lat != 0.0 && lng != 0.0 && lat in -89.9..89.9 && lng in -179.9..179.9) {
            val lbl = if (cityName.isNotBlank() && cc.isNotBlank()) "$cityName ($cc)" else cc.ifBlank { "VPN Exit" }
            updateTargetLocation(ctx, lat, lng, 35.0, activeAccuracy, lbl)
            if (!isSpoofingActive) start(ctx)
            AppLogger.log("GPS SPOOF AUTO-SYNC: Moved to VPN exit $lbl ($lat, $lng)")
            return
        }
        val preset = PRESET_CITIES.firstOrNull { it.countryCode.equals(cc, ignoreCase = true) }
        if (preset != null) {
            updateTargetLocation(ctx, preset.lat, preset.lng, preset.altitude, activeAccuracy, "${preset.cityName} (${preset.countryCode})")
            if (!isSpoofingActive) start(ctx)
            AppLogger.log("GPS SPOOF AUTO-SYNC: Moved to ${preset.cityName} (${preset.countryCode})")
        }
    }
}