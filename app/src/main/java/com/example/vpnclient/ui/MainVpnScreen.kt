package com.example.vpnclient.ui
import com.example.vpnclient.BuildConfig
import androidx.compose.foundation.gestures.detectDragGesturesAfterLongPress
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalHapticFeedback

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.SharedPreferences
import android.net.Uri
import android.net.VpnService
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.rounded.*
import androidx.compose.material.icons.automirrored.rounded.AltRoute
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.zIndex
import com.example.vpnclient.core.KpcToast
import com.example.vpnclient.core.KpcToastHost
import androidx.compose.animation.core.*
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Brush
import androidx.compose.foundation.Canvas
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Shadow
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.material.icons.filled.Search
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.rotate
import kotlin.math.cos
import kotlin.math.sin
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Share
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.ui.draw.shadow
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import com.example.vpnclient.R
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.vpnclient.core.AppLogger
import com.example.vpnclient.core.CoreBridge
import com.example.vpnclient.parser.ConfigGenerator
import com.example.vpnclient.parser.ConfigParser
import com.example.vpnclient.parser.ParsedConfig
import com.example.vpnclient.service.ServiceMode
import com.example.vpnclient.service.TunnelVpnService
import com.example.vpnclient.utils.GeoIpHelper
import android.Manifest
import androidx.compose.foundation.Image
import androidx.compose.ui.graphics.asImageBitmap
import com.example.vpnclient.utils.PingHelper
import com.example.vpnclient.utils.QrCodeHelper
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader

private var kpcServerFilterMode by mutableStateOf(0)
private var kpcServerFilterMenuExpanded by mutableStateOf(false)


enum class ThemeMode(val label: String) {
    LIGHT("Light"),
    DARK("Dark"),
    AUTO("Auto"),
    KEEP_THEME("Aurora")
}

object AppTheme {
  var isLight by mutableStateOf(false)
  var isKeepTheme by mutableStateOf(false)
  var isFa by mutableStateOf(false)
  val PureBlack: Color get() = when {
    isKeepTheme -> KeepThemePalette.ObsidianDeep
    isLight -> Color(0xFFF5F5F5)
    else -> Color(0xFF010B13)
  }
  val SurfaceDark: Color get() = when {
    isKeepTheme -> KeepThemePalette.NebulaMidnight
    isLight -> Color(0xFFECEFED)
    else -> Color(0xFF010B13)
  }
  val SurfaceCard: Color get() = when {
    isKeepTheme -> KeepThemePalette.CardBottom
    isLight -> Color(0xFFFFFFFF)
    else -> Color(0xFF08141E)
  }
  val SurfaceCardTop: Color get() = when {
    isKeepTheme -> KeepThemePalette.CardTop
    isLight -> Color(0xFFFFFFFF)
    else -> Color(0xFF1B1B1B)
  }
  val SurfaceCardBottom: Color get() = when {
    isKeepTheme -> KeepThemePalette.CardBottom
    isLight -> Color(0xFFFFFFFF)
    else -> Color(0xFF1B1B1B)
  }
  val SelectedCardTop: Color get() = when {
    isKeepTheme -> KeepThemePalette.CardSelectedTop
    isLight -> Color(0xFFEAF5F3)
    else -> Color(0xFF1B1B1B)
  }
  val SelectedCardBottom: Color get() = when {
    isKeepTheme -> KeepThemePalette.CardSelectedBottom
    isLight -> Color(0xFFFFFFFF)
    else -> Color(0xFF1B1B1B)
  }
  val SurfaceHover: Color get() = when {
    isKeepTheme -> KeepThemePalette.SurfaceHover
    isLight -> Color(0xFFE3E8E5)
    else -> Color(0xFF0B2234)
  }
  val BorderSubtle: Color get() = when {
    isKeepTheme -> KeepThemePalette.BorderAmethyst
    isLight -> Color(0xFFB2BEB5)
    else -> Color(0xFF153147)
  }
  val GrayLight: Color get() = when {
    isKeepTheme -> KeepThemePalette.StarlightText
    isLight -> Color(0xFF1F2421)
    else -> Color(0xFFE6EEF7)
  }
  val GrayMuted: Color get() = when {
    isKeepTheme -> KeepThemePalette.LavenderMuted
    isLight -> Color(0xFF696969)
    else -> Color(0xFF8196B2)
  }
  val GrayActive: Color get() = when {
    isKeepTheme -> KeepThemePalette.SacredGoldSoft
    isLight -> Color(0xFF4A4E4C)
    else -> Color(0xFF9FB2C9)
  }
  val ConfigCardBg: Color get() = when {
    isKeepTheme -> KeepThemePalette.CardBottom
    isLight -> Color(0xFFFFFFFF)
    else -> Color(0xFF1B1B1B)
  }
  val ConfigCardBorder: Color get() = when {
    isKeepTheme -> KeepThemePalette.BorderAmethyst
    isLight -> Color(0xFFD5DDD8)
    else -> Color(0xFF2D2D2D)
  }
  val AccentTeal: Color get() = when {
    isKeepTheme -> KeepThemePalette.AuroraCyan
    isLight -> Color(0xFF025352)
    else -> Color(0xFF2DD4BF)
  }
  val ActionBtnBg: Color get() = when {
    isKeepTheme -> Color(0xFF1D153F)
    isLight -> Color(0xFFF5F5F5)
    else -> Color(0xFF262626)
  }
  val ActionBtnBorder: Color get() = when {
    isKeepTheme -> Color(0xFF473284)
    isLight -> Color(0xFFB2BEB5)
    else -> Color(0xFF3A3A3A)
  }
  val ActionBtnIcon: Color get() = when {
    isKeepTheme -> Color(0xFFDDD6FE)
    isLight -> Color(0xFF696969)
    else -> Color(0xFFCBD5E1)
  }
}
object LocalSettings {
    private const val PREFS_NAME = "ngozar_settings_prefs"

    const val KEY_BYPASS_IR = "bypass_iran"
    const val KEY_ENABLE_DOH = "enable_doh"
    const val KEY_MTU = "mtu_size"
    const val KEY_AUTO_CONNECT = "auto_connect"
    const val KEY_SNIFFING = "enable_sniffing"
    const val KEY_ENABLE_LOCAL_PROXY = "enable_local_proxy"
    const val KEY_LOCAL_PROXY_PORT = "local_proxy_port"
    const val KEY_MUX = "enable_mux"
    const val KEY_MUX_CONCURRENCY = "mux_concurrency"
    const val KEY_MUX_XUDP_CONCURRENCY = "mux_xudp_concurrency"
    const val KEY_MUX_QUIC_HANDLING = "mux_quic_handling"
    const val KEY_ALLOW_LAN = "allow_lan_sharing"
    const val KEY_KILL_SWITCH = "kill_switch_enabled"
    const val KEY_ENABLE_IPV6 = "enable_ipv6"
    const val KEY_PREFER_IPV6 = "prefer_ipv6"
    const val KEY_LOCAL_DNS = "local_dns"
    const val KEY_FAKE_DNS = "fake_dns"
    const val KEY_REMOTE_DNS = "remote_dns"
    const val KEY_DOMESTIC_DNS = "domestic_dns"
    const val KEY_ENABLE_FRAGMENT = "enable_fragment"
    const val KEY_FRAGMENT_PACKETS = "fragment_packets"
    const val KEY_FRAGMENT_LENGTH = "fragment_length"
    const val KEY_FRAGMENT_INTERVAL = "fragment_interval"
    const val KEY_FRAGMENT_MAX_SPLIT = "fragment_max_split"
    const val KEY_LANGUAGE = "selected_language"
    const val KEY_THEME_MODE = "theme_mode"
    const val KEY_SERVICE_MODE = "service_mode"
    const val KEY_SELECTED_SERVER_ID = "selected_server_id"
    private const val KEY_SERVERS_JSON = "saved_servers_json"

    @Volatile private var startupDefaultsApplied = false

    private fun getPrefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

  fun applyStartupDefaults(context: Context) {
    if (startupDefaultsApplied) return
    startupDefaultsApplied = true
    val prefs = getPrefs(context)
    val ed = prefs.edit()
    if (!prefs.contains(KEY_LANGUAGE)) ed.putString(KEY_LANGUAGE, AppLanguage.EN.name)
    if (!prefs.contains(KEY_SNIFFING)) ed.putBoolean(KEY_SNIFFING, false)
    if (!prefs.contains(KEY_KILL_SWITCH)) ed.putBoolean(KEY_KILL_SWITCH, true)
    if (!prefs.contains(KEY_ENABLE_DOH)) ed.putBoolean(KEY_ENABLE_DOH, false)
    if (!prefs.contains(KEY_BYPASS_IR)) ed.putBoolean(KEY_BYPASS_IR, false)
    if (!prefs.contains(KEY_ENABLE_LOCAL_PROXY)) ed.putBoolean(KEY_ENABLE_LOCAL_PROXY, true)
    if (!prefs.getBoolean("light_theme_v2_applied", false)) {
      ed.putString(KEY_THEME_MODE, ThemeMode.LIGHT.name)
      ed.putBoolean("light_theme_v2_applied", true)
    }

    ed.apply()
  }
    fun getBoolean(context: Context, key: String, default: Boolean): Boolean =
        getPrefs(context).getBoolean(key, default)

    fun setBoolean(context: Context, key: String, value: Boolean) =
        getPrefs(context).edit().putBoolean(key, value).apply()

    fun getInt(context: Context, key: String, default: Int): Int =
        getPrefs(context).getInt(key, default)

    fun setInt(context: Context, key: String, value: Int) =
        getPrefs(context).edit().putInt(key, value).apply()

    fun getString(context: Context, key: String, default: String): String =
        getPrefs(context).getString(key, default) ?: default

    fun setString(context: Context, key: String, value: String) {
        getPrefs(context).edit().putString(key, value).apply()
    }

    @Synchronized
    fun saveServers(context: Context, servers: List<ServerNode>) {
        val jsonArray = JSONArray()
        for (server in servers) {
            val obj = JSONObject().apply {
                put("id", server.id)
                put("name", server.name)
                put("address", server.address)
                put("port", server.port)
                put("protocol", server.protocol)
                put("rawConfig", if (server.isVipLocked) com.example.vpnclient.core.VipConfigVault.encryptVipPayload(server.rawConfig) else server.rawConfig)
                put("countryFlag", server.countryFlag)
                put("pingMs", server.pingMs)
        put("isVipLocked", server.isVipLocked)
            }
            jsonArray.put(obj)
        }
        getPrefs(context).edit().putString(KEY_SERVERS_JSON, jsonArray.toString()).apply()
    }

    @Synchronized
    fun loadServers(context: Context): MutableList<ServerNode> {
        val jsonStr = getPrefs(context).getString(KEY_SERVERS_JSON, null) ?: return mutableListOf()
        val list = mutableListOf<ServerNode>()
        val seenIds = mutableSetOf<String>()
        try {
            val array = JSONArray(jsonStr)
            for (i in 0 until array.length()) {
                try {
                    val obj = array.getJSONObject(i)
                    var serverId = obj.optString("id", "").trim()
                    if (serverId.isEmpty() || !seenIds.add(serverId)) {
                        serverId = "${System.currentTimeMillis()}_${i}_${java.util.UUID.randomUUID().toString().take(8)}"
                        seenIds.add(serverId)
                    }
                    val serverName = obj.optString("name", "")
                    val serverAddr = obj.optString("address", "")
                    val serverPort = obj.optInt("port", 443)
                    val rawStored = obj.optString("rawConfig", "")
                    val raw = if (rawStored.startsWith("vipenc://", ignoreCase = true)) {
                        com.example.vpnclient.core.VipConfigVault.decryptVipPayload(rawStored).ifBlank { rawStored }
                    } else rawStored
                    val parsedOnLoad = if (raw.isNotBlank()) {
                        try { ConfigParser.parse(raw) } catch (_: Throwable) { null }
                    } else null
                    val finalName = serverName.ifBlank { parsedOnLoad?.name ?: serverAddr }
                    val finalAddr = serverAddr.ifBlank { parsedOnLoad?.server ?: "" }
                    val finalProto = obj.optString("protocol", "").ifBlank { parsedOnLoad?.protocol?.uppercase() ?: "VLESS" }
                    val savedFlag = obj.optString("countryFlag", "")
                    val validFlag = try {
                        GeoIpHelper.ensureValidFlag(savedFlag, finalAddr, finalName, raw)
                    } catch (_: Throwable) {
                        savedFlag.ifBlank { GeoIpHelper.GLOBE_EMOJI }
                    }
                    list.add(
                        ServerNode(
                            id = serverId,
                            name = finalName,
                            address = finalAddr,
                            port = if (serverPort > 0) serverPort else (parsedOnLoad?.port ?: 443),
                            protocol = finalProto,
                            rawConfig = raw,
                            countryFlag = validFlag,
                            pingMs = obj.optInt("pingMs", -1),
              isVipLocked = obj.optBoolean("isVipLocked", false)
                        )
                    )
                } catch (_: Throwable) {}
            }
        } catch (_: Throwable) {}
        return list
    }
}

enum class AppLanguage { FA, EN }

object Localization {
    fun get(lang: AppLanguage): Map<String, String> = when (lang) {
        AppLanguage.FA -> mapOf(
            "app_name" to "KeepConnect Pro",
            "tab_home" to "اتصال",
            "tab_settings" to "تنظیمات",
            "connect" to "متصل",
            "disconnect" to "متوقف",
            "mode_vpn" to "VPN",
            "mode_proxy" to "پروکسی",
            "servers" to "کانفیگ‌ها",
            "add_config_btn" to "افزودن +",
            "empty_servers" to "هیچ سروری اضافه نشده است\nبرای شروع از دکمه + بالا کانفیگ اضافه کنید",
            "no_server_selected" to "لطفاً ابتدا یک سرور انتخاب کنید",
            "options" to "مدیریت کانفیگ‌ها",
            "import_clipboard" to "افزودن از کلیپ‌بورد",
            "import_clipboard_sub" to "خواندن مستقیم لینک یا JSON کانفیگ از حافظه کپی",
            "core_engine_title" to "موتور هسته (Core Engine)",
            "core_engine_desc" to "پشتیبانی کامل از ۴ هسته (Xray، V2Fly، Sing-box و Aether). در حالت خودکار (Auto) بهترین هسته متناسب با پروتکل انتخاب می‌شود.",
            "tun_mode_title" to "حالت TUN Mode (موتور HevSocks5)",
            "tun_mode_desc" to "در حالت عادی اتصال مستقیم با هسته Xray انجام می‌شود. با روشن کردن این گزینه، ترافیک از لایه تانل HevSocks5 عبور می‌کند.",
            "import_qr" to "اسکن بارکد (QR Code)",
            "import_qr_sub" to "اسکن با دوربین یا انتخاب تصویر بارکد از گالری",
            "share_qr" to "اشتراک‌گذاری و بارکد (QR)",
            "share_qr_sub" to "نمایش بارکد، کپی لینک یا اشتراک‌گذاری کانفیگ",
            "import_manual" to "افزودن از JSON کامل / لینک",
            "import_manual_sub" to "وارد کردن کانفیگ کامل JSON یا لینک خام",
            "import_file" to "افزودن از فایل",
            "import_file_sub" to "بارگذاری کانفیگ از فایل متنی، conf یا JSON",
            "export_all" to "کپی همه کانفیگ‌ها",
            "split_tunnel" to "تفکیک برنامه‌ها (Split Tunneling)",
            "sec_vpn" to "تنظیمات شبکه VPN",
            "enable_ipv6" to "فعال‌سازی IPv6",
            "enable_ipv6_sub" to "پشتیبانی و مسیریابی آدرس‌های IPv6 در تانل VPN",
            "prefer_ipv6" to "اولویت با IPv6",
            "prefer_ipv6_sub" to "اولویت‌دهی به آدرس‌های IPv6 نسبت به IPv4 در اتصال",
            "local_dns" to "دی‌ان‌اس محلی (Local DNS)",
            "local_dns_sub" to "پردازش محلی درخواست‌های DNS روی پورت داخلی تانل",
            "fake_dns" to "دی‌ان‌اس مجازی (Fake DNS)",
            "fake_dns_sub" to "تخصیص آی‌پی مجازی برای افزایش سرعت اتصال و جلوگیری از نشت DNS",
            "mtu_label" to "اندازه بسته شبکه (MTU)",
            "sec_network" to "مسیریابی و شبکه",
            "bypass_ir" to "عبور مستقیم ترافیک داخلی",
            "bypass_ir_sub" to "سایت‌های داخلی (.ir) و شبکه محلی بدون فیلترشکن باز شوند",
            "doh_shield" to "سپر امنیتی DoH",
            "doh_shield_sub" to "رمزنگاری درخواست‌های DNS برای جلوگیری از تحریم و شنود",
            "kill_switch" to "کیل سوییچ (Kill Switch)",
            "kill_switch_sub" to "جلوگیری از نشت اینترنت در صورت قطع ناگهانی تانل VPN",
            "auto_failover" to "سوییچ خودکار سرور (Auto-Failover)",
            "auto_failover_sub" to "در صورت قطع شدن یا تایم‌اوت تانل، خودکار به سریع‌ترین سرور پشتیبان سوئیچ کند",
            "allow_lan" to "اشتراک‌گذاری در شبکه محلی (LAN)",
            "allow_lan_sub" to "امکان استفاده سایر دستگاه‌های متصل به وای‌فای از پروکسی",
            "sec_core" to "تنظیمات هسته (Core)",
            "local_proxy_title" to "پروکسی محلی (Local Proxy)",
            "local_proxy_sub" to "گوش دادن روی پورت محلی SOCKS5",
            "service_mode_title" to "حالت سرویس (VPN / پروکسی)",
            "service_mode_vpn_sub" to "تانل کامل کل سیستم (System-wide VPN TUN)",
            "service_mode_proxy_sub" to "فقط پروکسی محلی SOCKS5 بدون ساخت کارت شبکه VPN",
            "local_proxy_port_label" to "پورت پروکسی محلی (پیش‌فرض: 10808)",
            "sniffing" to "تشخیص هوشمند دامنه (Sniffing)",
            "sniffing_sub" to "شناسایی خودکار دامنه واقعی از ترافیک TLS و HTTP",
            "mux" to "مولتی‌پلکس (Mux)",
            "mux_sub" to "ارسال همزمان چندین درخواست روی یک اتصال واحد TCP",
            "mux_tcp_label" to "اتصالات همزمان TCP (-1 تا 1024)",
            "mux_xudp_label" to "اتصالات همزمان XUDP (1 تا 1024)",
            "mux_quic_label" to "مدیریت ترافیک QUIC در تانل Mux",
            "remote_dns_label" to "دی‌ان‌اس راه دور (Remote DNS - اختیاری)",
            "domestic_dns_label" to "دی‌ان‌اس داخلی (Domestic DNS - اختیاری)",
            "fragment_title" to "تنظیمات فرگمنت (Fragment)",
            "fragment_sub" to "تکه‌تکه کردن بسته‌های TLS / TCP برای عبور از فیلترینگ DPI",
            "fragment_packets_label" to "نوع بسته‌های فرگمنت",
            "fragment_length_label" to "طول قطعات (min-max)",
            "fragment_interval_label" to "فاصله زمانی (min-max)",
            "fragment_max_split_label" to "حداکثر تعداد برش",
            "sec_ui" to "تنظیمات ظاهر و برنامه",
            "two_col_title" to "نمایش دو ستونه کانفیگ‌ها",
            "two_col_sub" to "نمایش فشرده و استاندارد لیست سرورها در دو ستون کنار هم",
            "lang_label" to "زبان برنامه",
            "theme_label" to "پوسته برنامه",
            "auto_connect" to "اتصال خودکار هنگام روشن شدن گوشی",
            "auto_connect_sub" to "راه‌اندازی خودکار آخرین کانفیگ پس از بوت شدن اندروید",

            "edit_server" to "ویرایش مشخصات سرور",
            "save" to "ذخیره",
            "cancel" to "انصراف",
            "delete" to "حذف",
            "copy_link" to "کپی لینک",
            "manual_dialog_title" to "افزودن از JSON کامل / لینک",
            "manual_input_hint" to "کانفیگ کامل JSON یا لینک کانفیگ را وارد کنید",
            "submit_add" to "ثبت و افزودن",
            "toast_imported" to "کانفیگ با موفقیت اضافه و انتخاب شد",
            "toast_invalid" to "فرمت کانفیگ نامعتبر است",
            "toast_clipboard_empty" to "کلیپ‌بورد خالی است",
            "toast_saved" to "تغییرات با موفقیت ذخیره شد",
            "toast_copied" to "در کلیپ‌بورد کپی شد",
            "toast_all_exported" to "کانفیگ کپی شد",
            "timeout" to "تایم‌اوت"
        )
        AppLanguage.EN -> mapOf(
            "app_name" to "KeepConnect Pro",
            "tab_home" to "Home",
            "tab_settings" to "Settings",
            "connect" to "STARTED",
            "disconnect" to "STOPPED",
            "mode_vpn" to "VPN",
            "mode_proxy" to "Proxy",
            "servers" to "Servers",
            "add_config_btn" to "Add +",
            "empty_servers" to "No servers added yet\nUse the + button above to import configs",
            "no_server_selected" to "Please select a server first",
            "options" to "Config Hub",
            "import_clipboard" to "Import from Clipboard",
            "import_clipboard_sub" to "Parse URI or full JSON config from clipboard",
            "core_engine_title" to "Core Engine",
            "core_engine_desc" to "Supports Xray, V2Fly (v2ray-core), Sing-box, and Aether engines. Auto mode selects the optimal core per protocol.",
            "tun_mode_title" to "TUN Mode (HevSocks5 Tunnel)",
            "tun_mode_desc" to "By default, connection runs directly via Xray core. Enable this to route traffic through HevSocks5 TUN layer.",
            "import_qr" to "Scan QR Code",
            "import_qr_sub" to "Scan QR with camera or pick image from gallery",
            "share_qr" to "Share & QR Code",
            "share_qr_sub" to "Generate QR code and share config link",
            "import_manual" to "Import from Full JS",
            "import_manual_sub" to "Paste full JSON config or raw URI",
            "import_file" to "Import from File",
            "import_file_sub" to "Load configurations from local .json, .conf, or .txt file",
            "export_all" to "Export All Configs",
            "split_tunnel" to "Per-App Split Tunneling",
            "sec_vpn" to "VPN Setting",
            "enable_ipv6" to "Enable IPv6",
            "enable_ipv6_sub" to "Enable IPv6 address and routing inside VPN tunnel",
            "prefer_ipv6" to "Prefer IPv6",
            "prefer_ipv6_sub" to "Prioritize IPv6 over IPv4 when resolving domains",
            "local_dns" to "Local DNS",
            "local_dns_sub" to "Resolve DNS requests locally through the tunnel port",
            "fake_dns" to "Fake DNS",
            "fake_dns_sub" to "Use virtual IP pool for instant resolution & zero DNS leak",
            "mtu_label" to "Network Interface MTU",
            "sec_network" to "Routing & Network",
            "bypass_ir" to "Bypass Domestic LAN",
            "bypass_ir_sub" to "Route domestic domains (.ir) and local LAN IPs directly",
            "doh_shield" to "DoH Shield",
            "doh_shield_sub" to "Encrypt DNS queries via DNS-over-HTTPS to prevent poisoning",
            "kill_switch" to "Kill Switch",
            "kill_switch_sub" to "Block network traffic if the VPN tunnel drops unexpectedly",
            "auto_failover" to "Auto-Failover",
            "auto_failover_sub" to "Automatically switch to the fastest backup server if the active tunnel drops",
            "allow_lan" to "Allow LAN Sharing",
            "allow_lan_sub" to "Allow other devices on the same Wi-Fi to use the proxy",
            "sec_core" to "Core Setting",
            "local_proxy_title" to "Local Proxy",
            "local_proxy_sub" to "Listen on local SOCKS5 port",
            "service_mode_title" to "Service Mode (VPN / Proxy)",
            "service_mode_vpn_sub" to "System-wide VPN Tunnel (TUN)",
            "service_mode_proxy_sub" to "Local SOCKS5 Proxy Only (No VPN TUN)",
            "local_proxy_port_label" to "Local Proxy Port (Default: 10808)",
            "sniffing" to "Domain Sniffing",
            "sniffing_sub" to "Automatically detect target domains from TLS & HTTP traffic",
            "mux" to "Multiplexing (Mux)",
            "mux_sub" to "Multiplex concurrent streams over a single TCP connection",
            "mux_tcp_label" to "TCP Connections (-1 to 1024)",
            "mux_xudp_label" to "XUDP Connections (1 to 1024)",
            "mux_quic_label" to "Handling of QUIC in Mux Tunnel",
            "remote_dns_label" to "Remote DNS (tcp/udp/https/quic) (optional)",
            "domestic_dns_label" to "Domestic DNS (optional)",
            "fragment_title" to "Fragment Setting",
            "fragment_sub" to "Split TLS / TCP packets to bypass deep packet inspection (DPI)",
            "fragment_packets_label" to "Fragment Packets",
            "fragment_length_label" to "Fragment Length (min-max)",
            "fragment_interval_label" to "Fragment Interval (min-max)",
            "fragment_max_split_label" to "Fragment Max Split",
            "sec_ui" to "UI Setting",
            "two_col_title" to "Use two column layout",
            "two_col_sub" to "Display server configs in a compact 2-column grid",
            "lang_label" to "Language",
            "theme_label" to "Theme",
            "auto_connect" to "Auto-connect on Boot",
            "auto_connect_sub" to "Start tunnel automatically when device boots",

            "edit_server" to "Edit Server Config",
            "save" to "Save",
            "cancel" to "Cancel",
            "delete" to "Delete",
            "copy_link" to "Copy Link",
            "manual_dialog_title" to "Import from Full JS",
            "manual_input_hint" to "Paste Full JSON ({ ... }) or Config URI",
            "submit_add" to "Import",
            "toast_imported" to "Configuration imported & selected",
            "toast_invalid" to "Invalid configuration format",
            "toast_clipboard_empty" to "Clipboard is empty",
            "toast_saved" to "Changes saved successfully",
            "toast_copied" to "Copied to clipboard",
            "toast_all_exported" to "configs copied",
            "timeout" to "Timeout"
        )
    }
}
data class ServerNode(
    val id: String,
    val name: String,
    val address: String,
    val port: Int,
    val protocol: String,
    val rawConfig: String,
    var countryFlag: String = "🌐",
    var pingMs: Int = -1,
  val isVipLocked: Boolean = false
)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun MainVpnScreen() {
    val context = LocalContext.current
    val coroutineScope = rememberCoroutineScope()
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    remember { LocalSettings.applyStartupDefaults(context) }
    var currentTab by remember { mutableStateOf(0) }
    var showFirstLaunchThemePicker by remember { mutableStateOf(!LocalSettings.getBoolean(context, "onboarding_theme_selected", false)) }
    val savedLangStr = LocalSettings.getString(context, LocalSettings.KEY_LANGUAGE, AppLanguage.EN.name)
    var currentLanguage by remember {
        mutableStateOf(
            try { AppLanguage.valueOf(savedLangStr) } catch (_: Exception) { AppLanguage.EN }
        )
    }
    val strings = remember(currentLanguage) { Localization.get(currentLanguage) }
    val isFa = currentLanguage == AppLanguage.FA

    val savedThemeStr = LocalSettings.getString(context, LocalSettings.KEY_THEME_MODE, ThemeMode.DARK.name)
    var currentThemeMode by remember {
        mutableStateOf(
            try { ThemeMode.valueOf(savedThemeStr) } catch (_: Exception) { ThemeMode.DARK }
        )
    }
  val systemInDark = isSystemInDarkTheme()
  val rootView = androidx.compose.ui.platform.LocalView.current
  SideEffect {
    AppTheme.isFa = (currentLanguage == AppLanguage.FA)
    KpcToast.isFa = (currentLanguage == AppLanguage.FA)
    AppTheme.isKeepTheme = (currentThemeMode == ThemeMode.KEEP_THEME)
    AppTheme.isLight = when (currentThemeMode) {
      ThemeMode.LIGHT -> true
      ThemeMode.DARK -> false
      ThemeMode.KEEP_THEME -> false
      ThemeMode.AUTO -> !systemInDark
    }
    val win = (rootView.context as? Activity)?.window
    if (win != null) {
      val barColor = when {
        AppTheme.isKeepTheme -> 0xFF060412.toInt()
        AppTheme.isLight -> 0xFFF5F5F5.toInt()
        else -> 0xFF010B13.toInt()
      }
      @Suppress("DEPRECATION")
      win.statusBarColor = barColor
      @Suppress("DEPRECATION")
      win.navigationBarColor = barColor
      val insetsCtrl = androidx.core.view.WindowCompat.getInsetsController(win, rootView)
      insetsCtrl.isAppearanceLightStatusBars = AppTheme.isLight
      insetsCtrl.isAppearanceLightNavigationBars = AppTheme.isLight
    }
  }
    val savedModeStr = LocalSettings.getString(context, LocalSettings.KEY_SERVICE_MODE, ServiceMode.VPN.name)
    var currentServiceMode by remember {
        mutableStateOf(
            try { ServiceMode.valueOf(savedModeStr) } catch (_: Exception) { ServiceMode.VPN }
        )
    }

    val servers = remember { mutableStateListOf<ServerNode>().apply { addAll(LocalSettings.loadServers(context)) } }

    val savedSelectedId = LocalSettings.getString(context, LocalSettings.KEY_SELECTED_SERVER_ID, "")
    var selectedServerId by remember {
        mutableStateOf(
            if (servers.any { it.id == savedSelectedId }) savedSelectedId else servers.firstOrNull()?.id ?: ""
        )
    }

    var isConnected by remember { mutableStateOf(TunnelVpnService.isVpnActive) }

    val screenLifecycleOwner = androidx.compose.ui.platform.LocalLifecycleOwner.current
    DisposableEffect(screenLifecycleOwner) {
        val obs = androidx.lifecycle.LifecycleEventObserver { _, event ->
            when (event) {
                androidx.lifecycle.Lifecycle.Event.ON_START,
                androidx.lifecycle.Lifecycle.Event.ON_RESUME -> KpcToast.isAppVisible = true
                androidx.lifecycle.Lifecycle.Event.ON_PAUSE,
                androidx.lifecycle.Lifecycle.Event.ON_STOP -> KpcToast.isAppVisible = false
                else -> {}
            }
        }
        screenLifecycleOwner.lifecycle.addObserver(obs)
        KpcToast.isAppVisible = true
        onDispose {
            screenLifecycleOwner.lifecycle.removeObserver(obs)
            KpcToast.isAppVisible = false
        }
    }
    LaunchedEffect(Unit) {
        coroutineScope.launch(Dispatchers.IO) {
            try { ConfigGenerator.syncRoutingPrefs(context) } catch (_: Throwable) {}
            try { GeoIpHelper.init(context) } catch (_: Throwable) {}
            try { com.example.vpnclient.core.AetherBridge.init(context) } catch (_: Throwable) {}
            // Defer non-critical push polling so cold-start UI renders immediately with zero contention
            delay(1400)
            try {
                com.example.vpnclient.core.PushNotificationManager.ensureChannelCreated(context)
                com.example.vpnclient.core.PushNotificationManager.scheduleBackgroundPolling(context)
                com.example.vpnclient.core.PushNotificationManager.checkAndDeliver(context, forceShowLatest = false)
            } catch (_: Throwable) {}
        }
        while (true) {
            if (!KpcToast.isAppVisible) {
                androidx.compose.runtime.snapshotFlow { KpcToast.isAppVisible }.first { it }
            }
            val activeNow = TunnelVpnService.isVpnActive || TunnelVpnService.isConnecting || TunnelVpnService.isKillSwitchEngaged
            isConnected = activeNow
            val savedId = LocalSettings.getString(context, LocalSettings.KEY_SELECTED_SERVER_ID, "")
            val liveExitCc = TunnelVpnService.connectedCountryCode.trim().uppercase()
            if (TunnelVpnService.isVpnActive && liveExitCc.length == 2 && selectedServerId.isNotBlank()) {
                val activeIdx = servers.indexOfFirst { it.id == selectedServerId }
                if (activeIdx != -1) {
                    val liveFlag = GeoIpHelper.countryCodeToEmoji(liveExitCc)
                    if (liveFlag != GeoIpHelper.GLOBE_EMOJI && servers[activeIdx].countryFlag != liveFlag) {
                        GeoIpHelper.cacheHostCountry(servers[activeIdx].address, liveExitCc, isLiveVerified = true)
                        servers[activeIdx] = servers[activeIdx].copy(countryFlag = liveFlag)
                        LocalSettings.saveServers(context, servers)
                    }
                }
            }
            if (savedId.isNotBlank() && savedId != selectedServerId) {
                selectedServerId = savedId
            }
            delay(if (activeNow) 1400L else 2200L)
        }
    }

    // dead-state-cleaned
    var showAddProtocolSheet by remember { mutableStateOf(false) }
    var isCreatingNewServer by remember { mutableStateOf(false) }
    var showManualInputDialog by remember { mutableStateOf(false) }
    var showQrImportDialog by remember { mutableStateOf(false) }
    var serverForQrShare by remember { mutableStateOf<ServerNode?>(null) }
    var manualConfigText by remember { mutableStateOf("") }
    var showAppFilterDialog by remember { mutableStateOf(false) }
    var showRoutingSettingDialog by remember { mutableStateOf(false) }
    var showSubscriptionDialog by remember { mutableStateOf(false) }
    var showCheckUpdateDialog by remember { mutableStateOf(false) }
    var startupVpsUpdate by remember { mutableStateOf<com.example.vpnclient.core.AppUpdateCheckResult?>(null) }
    LaunchedEffect(Unit) {
        if (com.example.vpnclient.core.CoreUpdaterManager.getVpsUpdateUrl(context).isNotBlank()) {
            delay(2200)
            val res = withContext(Dispatchers.IO) {
                com.example.vpnclient.core.CoreUpdaterManager.checkAppUpdate(context)
            }
            if (res.hasUpdate && res.downloadUrl.isNotBlank()) {
                startupVpsUpdate = res
            }
        }
    }
    var showBackupRestoreDialog by remember { mutableStateOf(false) }
    var showAboutKeepConnectDialog by remember { mutableStateOf(false) }
    var showTerminalDialog by remember { mutableStateOf(false) }
    var showScannerSuiteDialog by remember { mutableStateOf(false) }
    var showSniScannerDialog by remember { mutableStateOf(false) }
    var showGpsSpoofDialog by remember { mutableStateOf(false) }
    var showFreeConfigFinderDialog by remember { mutableStateOf(false) }
    var showWifiShareDialog by remember { mutableStateOf(false) }
    var showFirefoxVpnDialog by remember { mutableStateOf(false) }
    var showExtraServicesHubDialog by remember { mutableStateOf(false) }
    var extraServicesInitialTab by remember { mutableIntStateOf(0) }
    var showVpsDeployDialog by remember { mutableStateOf(false) }
    var showGeoTrafficDialog by remember { mutableStateOf(false) }
    var autoFailoverEnabled by remember { mutableStateOf(LocalSettings.getBoolean(context, com.example.vpnclient.core.TunnelMonitorEngine.KEY_AUTO_FAILOVER, false)) }
    // vip-exp-cleaned
  var isToolsMenuExpanded by remember { mutableStateOf(true) }
    var showVipManageDialog by remember { mutableStateOf(false) }
    var showKeepConfigSheet by remember { mutableStateOf(false) }
    var lockedDnsServerToConfigure by remember { mutableStateOf<ServerNode?>(null) }
    var vipManageInitialProto by remember { mutableStateOf("vless") }
    var isFetchingVipProto by remember { mutableStateOf<String?>(null) }
    var isTestingPings by remember { mutableStateOf(false) }
    var savedPillMessage by remember { mutableStateOf<String?>(null) }
    var savedPillSeq by remember { mutableStateOf(0) }

    fun showSavedPill(detail: String = "") {
        val base = if (isFa) "تغییر اعمال شد ✓" else "Setting Applied ✓"
        val fullMsg = if (detail.isNotBlank()) "$base • $detail" else base
        savedPillMessage = fullMsg
        savedPillSeq++
        if (currentTab == 0) {
            KpcToast.makeText(context, fullMsg, Toast.LENGTH_SHORT).show()
        }
    }
    LaunchedEffect(savedPillSeq) {
        if (savedPillSeq > 0) {
            delay(1850)
            savedPillMessage = null
        }
    }
    var bypassDomestic by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_BYPASS_IR, false)) }
    var useTwoColumnLayout by remember { mutableStateOf(LocalSettings.getBoolean(context, "use_two_column_layout", false)) }
    var serverSearchQuery by remember { mutableStateOf("") }
    var showUniversalSearchDialog by remember { mutableStateOf(false) }
    var selectedCoreEngine by remember { mutableStateOf(LocalSettings.getString(context, "pref_core_engine_mode", "auto")) }
    // mtu-dead-cleaned
    var tunModeEnabled by remember { mutableStateOf(LocalSettings.getBoolean(context, "pref_enable_tun_mode", false)) }
    var enableDoH by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_ENABLE_DOH, false)) }
    var killSwitchEnabled by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_KILL_SWITCH, true)) }
    var enableIpv6 by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_ENABLE_IPV6, false)) }
    var preferIpv6 by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_PREFER_IPV6, false)) }
    var localDns by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_LOCAL_DNS, false)) }
    var fakeDns by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_FAKE_DNS, false)) }
    var enableSniffing by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_SNIFFING, false)) }
    var enableLocalProxy by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_ENABLE_LOCAL_PROXY, true)) }
    var localProxyPortText by remember { mutableStateOf(LocalSettings.getInt(context, LocalSettings.KEY_LOCAL_PROXY_PORT, 10808).toString()) }
    var enableMux by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_MUX, false)) }
    var muxConcurrencyText by remember { mutableStateOf(LocalSettings.getInt(context, LocalSettings.KEY_MUX_CONCURRENCY, 8).toString()) }
    var muxXudpConcurrencyText by remember { mutableStateOf(LocalSettings.getInt(context, LocalSettings.KEY_MUX_XUDP_CONCURRENCY, 16).toString()) }
    var muxQuicHandling by remember { mutableStateOf(LocalSettings.getString(context, LocalSettings.KEY_MUX_QUIC_HANDLING, "reject")) }
    var remoteDns by remember { mutableStateOf(LocalSettings.getString(context, LocalSettings.KEY_REMOTE_DNS, "")) }
    var domesticDns by remember { mutableStateOf(LocalSettings.getString(context, LocalSettings.KEY_DOMESTIC_DNS, "")) }
    var enableFragment by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_ENABLE_FRAGMENT, false)) }
    var fragmentPackets by remember { mutableStateOf(LocalSettings.getString(context, LocalSettings.KEY_FRAGMENT_PACKETS, "tlshello")) }
    var fragmentLength by remember { mutableStateOf(LocalSettings.getString(context, LocalSettings.KEY_FRAGMENT_LENGTH, "10-20")) }
    var fragmentInterval by remember { mutableStateOf(LocalSettings.getString(context, LocalSettings.KEY_FRAGMENT_INTERVAL, "10-20")) }
    var fragmentMaxSplit by remember { mutableStateOf(LocalSettings.getString(context, LocalSettings.KEY_FRAGMENT_MAX_SPLIT, "")) }
    var allowLan by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_ALLOW_LAN, false)) }
    var autoConnect by remember { mutableStateOf(LocalSettings.getBoolean(context, LocalSettings.KEY_AUTO_CONNECT, false)) }
    var mtuValue by remember { mutableStateOf(LocalSettings.getInt(context, LocalSettings.KEY_MTU, 1420).toFloat()) }

    var serverToEdit by remember { mutableStateOf<ServerNode?>(null) }
    val markedServerIds = remember { mutableStateListOf<String>() }
    val markHistoryStack = remember { mutableStateListOf<List<String>>() }

    fun pushMarkState() {
        markHistoryStack.add(markedServerIds.toList())
    }

    BackHandler(
        enabled = drawerState.isOpen ||
            currentTab != 0 ||
            markedServerIds.isNotEmpty() ||
            kpcServerFilterMenuExpanded ||
            showAddProtocolSheet ||
            showManualInputDialog || showQrImportDialog || serverForQrShare != null ||
            showAppFilterDialog ||
            showRoutingSettingDialog ||
            showSubscriptionDialog ||
            showCheckUpdateDialog ||
            showBackupRestoreDialog ||
            showVipManageDialog ||
            showKeepConfigSheet ||
            lockedDnsServerToConfigure != null ||
            showUniversalSearchDialog || showAboutKeepConnectDialog || showTerminalDialog || showScannerSuiteDialog || showSniScannerDialog || showGpsSpoofDialog || showFreeConfigFinderDialog || showFirefoxVpnDialog || showExtraServicesHubDialog || showWifiShareDialog || showVpsDeployDialog || showGeoTrafficDialog ||
            serverToEdit != null ||
            AppLogger.showLogDialog
    ) {
        when {
            AppLogger.showLogDialog -> AppLogger.showLogDialog = false
            serverToEdit != null -> serverToEdit = null
            serverForQrShare != null -> serverForQrShare = null
            showQrImportDialog -> showQrImportDialog = false
            showManualInputDialog -> showManualInputDialog = false
            showAddProtocolSheet -> showAddProtocolSheet = false
            // cfg-hub-cleaned
            lockedDnsServerToConfigure != null -> lockedDnsServerToConfigure = null
            showKeepConfigSheet -> showKeepConfigSheet = false
            showVipManageDialog -> showVipManageDialog = false
            showGeoTrafficDialog -> showGeoTrafficDialog = false
            showVpsDeployDialog -> showVpsDeployDialog = false
            showFirefoxVpnDialog -> showFirefoxVpnDialog = false
            showExtraServicesHubDialog -> showExtraServicesHubDialog = false
            showWifiShareDialog -> showWifiShareDialog = false
            showFreeConfigFinderDialog -> showFreeConfigFinderDialog = false
            showGpsSpoofDialog -> showGpsSpoofDialog = false
            showSniScannerDialog -> showSniScannerDialog = false
            showScannerSuiteDialog -> showScannerSuiteDialog = false
            showTerminalDialog -> showTerminalDialog = false
            showAboutKeepConnectDialog -> showAboutKeepConnectDialog = false
            showBackupRestoreDialog -> showBackupRestoreDialog = false
            showCheckUpdateDialog -> showCheckUpdateDialog = false
            showSubscriptionDialog -> showSubscriptionDialog = false
            showRoutingSettingDialog -> showRoutingSettingDialog = false
            showAppFilterDialog -> showAppFilterDialog = false
            drawerState.isOpen -> coroutineScope.launch { drawerState.close() }
            kpcServerFilterMenuExpanded -> kpcServerFilterMenuExpanded = false
            showUniversalSearchDialog -> {
                if (serverSearchQuery.isNotEmpty()) serverSearchQuery = ""
                else showUniversalSearchDialog = false
            }
            markedServerIds.isNotEmpty() -> {
                if (markHistoryStack.isNotEmpty()) {
                    val prevSnapshot = markHistoryStack.removeAt(markHistoryStack.lastIndex)
                    markedServerIds.clear()
                    markedServerIds.addAll(prevSnapshot)
                } else {
                    markedServerIds.clear()
                }
            }
            currentTab != 0 -> currentTab = 0
        }
    }
    fun addParsedServerImmediately(parsed: ParsedConfig, originalRaw: String) {
        val isDnsOrIni = ConfigParser.isWireGuardIniConfig(originalRaw) ||
            ConfigParser.isDnsTunnelTomlOrJson(originalRaw) ||
            com.example.vpnclient.parser.AmneziaConfigDecoder.isAmneziaJson(originalRaw) ||
            originalRaw.trim().startsWith("vpn://", ignoreCase = true) ||
            parsed.protocol.lowercase() in listOf("openvpn", "ovpn", "amneziawg", "awg", "wireguard", "wg", "stormdns", "cottendns", "masterdns", "masterdnsvpn", "dnstt", "vaydns", "slipstream")
        val normalizedRaw = if (isDnsOrIni) parsed.toRawConfig().ifBlank { originalRaw } else originalRaw
        val fastFlag = GeoIpHelper.detectFlagFast(parsed.server, parsed.name, normalizedRaw)
        val newServer = ServerNode(
            id = "${System.currentTimeMillis()}_${java.util.UUID.randomUUID().toString().take(8)}",
            name = parsed.name.ifBlank { "${parsed.protocol.uppercase()}-${parsed.server}" },
            address = parsed.server,
            port = parsed.port,
            protocol = parsed.protocol.uppercase(),
            rawConfig = normalizedRaw,
            countryFlag = fastFlag
        )
        kpcServerFilterMode = 0
        servers.add(newServer)
        selectedServerId = newServer.id
        LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, newServer.id)
        LocalSettings.saveServers(context, servers)
        if (com.example.vpnclient.core.DnsTunnelLocalProxy.isDnsTunnelProtocol(parsed.protocol)) {
            coroutineScope.launch(Dispatchers.IO) {
                try {
                    val nsStatus = com.example.vpnclient.core.DnsTunnelLocalProxy.checkCloudflareNsRecord(parsed.server, 2800)
                    com.example.vpnclient.core.AppLogger.log("DNS IMPORT [${parsed.protocol.uppercase()} | ENC=${com.example.vpnclient.core.DnsTunnelLocalProxy.encryptionLabel(parsed.encryption)} | TYPE=${parsed.serviceName.uppercase()}]: $nsStatus")
                } catch (_: Throwable) {}
            }
        }
        if (fastFlag == GeoIpHelper.GLOBE_EMOJI) {
            coroutineScope.launch {
                val resolved = GeoIpHelper.resolveCountryFlag(newServer.address, newServer.name, newServer.rawConfig)
                if (resolved != GeoIpHelper.GLOBE_EMOJI) {
                    val idx = servers.indexOfFirst { it.id == newServer.id }
                    if (idx != -1) {
                        servers[idx] = servers[idx].copy(countryFlag = resolved)
                        LocalSettings.saveServers(context, servers)
                    }
                }
            }
        }
    }
    fun importSingleConfig(raw: String) {
        var trimmed = raw.trimStart('\uFEFF').trim()
        if (trimmed.isEmpty()) return
        if (trimmed.startsWith("kpcenc://", ignoreCase = true) || trimmed.startsWith("vipenc://", ignoreCase = true)) {
      val dec = com.example.vpnclient.core.VipConfigVault.decryptVipPayload(trimmed)
      if (dec.isNotBlank()) trimmed = dec.trim()
    }

        // Auto-decode Base64 subscription / multi-link blocks pasted from clipboard
        if (!trimmed.contains("://") && !trimmed.startsWith("{") && !ConfigParser.isWireGuardIniConfig(trimmed) && !ConfigParser.isDnsTunnelTomlOrJson(trimmed)) {
            val decodedBlock = ConfigParser.decodeBase64Safe(trimmed)
            if (!decodedBlock.isNullOrBlank()) {
                trimmed = decodedBlock.trim()
            }
        }

        // If multi-line list of URIs, import all of them
        val nonEmptyLines = trimmed.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith("//") }
        if (nonEmptyLines.size > 1 && !trimmed.startsWith("{") && !com.example.vpnclient.core.OpenVpnEngine.isOpenVpnProfile(trimmed) && !ConfigParser.isWireGuardIniConfig(trimmed) && !ConfigParser.isDnsTunnelTomlOrJson(trimmed)) {
            var count = 0
            for (line in nonEmptyLines) {
                val p = ConfigParser.parse(line)
                if (p != null) {
                    addParsedServerImmediately(p, line)
                    count++
                }
            }
            if (count > 0) {
                com.example.vpnclient.core.KpcToast.makeText(context, strings["toast_imported"], Toast.LENGTH_SHORT).show()
                return
            }
        }
        // 1. Direct single config / TOML / JSON parse
        val directParsed = ConfigParser.parse(trimmed)
        if (directParsed != null) {
            addParsedServerImmediately(directParsed, trimmed)
            com.example.vpnclient.core.KpcToast.makeText(context, strings["toast_imported"], Toast.LENGTH_SHORT).show()
            return
        }

        // 2. Multi-line or embedded links (e.g. Telegram text containing stormdns://, masterdns://, vless://, etc.)
        if (!trimmed.startsWith("{")) {
            val schemeRegex = Regex("""(?:firefoxvpn|fxvpn|ffvpn|operavpn|ssh|openvpn|ovpn|vpn|aether|tor-only|aether-tor|warp-tor|gool|psiphon-only|warp-psiphon|psiphon|cfon|oblivion|serverless|iran-serverless|domainfronting|df|mitm|mitm-df|stormdns|storm|sdns|masterdns|masterdnsvpn|mdns|cottendns|whitedns|soar|dnst|dnstt|slowdns|dns|vaydns|slipstream|slipnet|slipnet-enc|noizdns|vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|tuicv5|warp|masque-h2|masque-http2|masque2|masque|warp-masque|ssh3|trusttunnel|tt|sudoku|calltunnel|call|gooserelay|goose|wireguard|wg|amneziawg|awg|socks|socks5|http|https|proxychain|chain)://[^\s"<>]+""", RegexOption.IGNORE_CASE)
            val matches = schemeRegex.findAll(trimmed).map { it.value.trim() }.toList()
            var importedCount = 0
            if (matches.isNotEmpty()) {
                for (candidate in matches) {
                    val p = ConfigParser.parse(candidate)
                    if (p != null) {
                        addParsedServerImmediately(p, candidate)
                        importedCount++
                    }
                }
            } else {
                for (line in trimmed.lines()) {
                    val cleanLine = line.trim()
                    if (cleanLine.isNotEmpty()) {
                        val p = ConfigParser.parse(cleanLine)
                        if (p != null) {
                            addParsedServerImmediately(p, cleanLine)
                            importedCount++
                        }
                    }
                }
            }
            if (importedCount > 0) {
                com.example.vpnclient.core.KpcToast.makeText(context, strings["toast_imported"], Toast.LENGTH_SHORT).show()
                return
            }
        }

        // 3. Full JSON Config Support (Xray / Sing-box / MasterDNS / StormDNS Full JSON)
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            try {
                val root = JSONObject(trimmed)
                val outbounds = root.optJSONArray("outbounds")
                val targetObj = if (outbounds != null && outbounds.length() > 0) {
                    var mainOut = outbounds.getJSONObject(0)
                    for (i in 0 until outbounds.length()) {
                        val candidate = outbounds.optJSONObject(i) ?: continue
                        val t = candidate.optString("tag", "").lowercase()
                        val p = (candidate.optString("protocol").ifBlank { candidate.optString("type") }).lowercase()
                        if (t != "direct" && t != "block" && t != "dns-out" && p != "freedom" && p != "blackhole" && p != "dns") {
                            mainOut = candidate
                            break
                        }
                    }
                    mainOut
                } else root

                if (ConfigParser.isDnsTunnelTomlOrJson(targetObj.toString())) {
                    val dnsParsed = ConfigParser.parse(targetObj.toString())
                    if (dnsParsed != null) {
                        addParsedServerImmediately(dnsParsed, dnsParsed.toRawConfig())
                        com.example.vpnclient.core.KpcToast.makeText(context, strings["toast_imported"], Toast.LENGTH_SHORT).show()
                        return
                    }
                }

                if (outbounds != null && outbounds.length() > 0) {
                    val protoRaw = targetObj.optString("protocol").ifBlank { targetObj.optString("type", "JSON") }.uppercase()
                    val settings = targetObj.optJSONObject("settings")
                    val vnext0 = settings?.optJSONArray("vnext")?.optJSONObject(0)
                    val srv0 = settings?.optJSONArray("servers")?.optJSONObject(0)
                    val peer0 = settings?.optJSONArray("peers")?.optJSONObject(0)
                    val ep = peer0?.optString("endpoint", "") ?: ""

                    val host = when {
                        vnext0 != null && vnext0.optString("address").isNotBlank() -> vnext0.optString("address")
                        srv0 != null && srv0.optString("address").isNotBlank() -> srv0.optString("address")
                        settings != null && settings.optString("address").isNotBlank() -> settings.optString("address")
                        ep.isNotBlank() -> ep.substringBeforeLast(":").removeSurrounding("[", "]")
                        targetObj.optString("server").isNotBlank() -> targetObj.optString("server")
                        targetObj.optJSONArray("domains")?.optString(0)?.isNotBlank() == true -> targetObj.optJSONArray("domains")?.optString(0) ?: "127.0.0.1"
                        else -> "127.0.0.1"
                    }.trim()

                    val port = when {
                        vnext0 != null && vnext0.optInt("port", 0) > 0 -> vnext0.optInt("port", 443)
                        srv0 != null && srv0.optInt("port", 0) > 0 -> srv0.optInt("port", 443)
                        settings != null && settings.optInt("port", 0) > 0 -> settings.optInt("port", 443)
                        ep.contains(":") -> ep.substringAfterLast(":").toIntOrNull() ?: 51820
                        targetObj.optInt("server_port", 0) > 0 -> targetObj.optInt("server_port", 443)
                        else -> 443
                    }

                    val remark = root.optString("remarks")
                        .ifBlank { root.optString("ps") }
                        .ifBlank { targetObj.optString("tag") }
                        .ifBlank { "JS-$protoRaw-$host" }

                    val flag = GeoIpHelper.detectFlagFast(host, remark)
                    val newServer = ServerNode(
                        id = System.currentTimeMillis().toString() + "_" + trimmed.hashCode(),
                        name = remark,
                        address = host,
                        port = port,
                        protocol = protoRaw,
                        rawConfig = trimmed,
                        countryFlag = flag
                    )
                    servers.add(newServer)
                    selectedServerId = newServer.id
                    LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, newServer.id)
                    LocalSettings.saveServers(context, servers)
                    com.example.vpnclient.core.KpcToast.makeText(context, strings["toast_imported"], Toast.LENGTH_SHORT).show()
                    return
                }
            } catch (_: Throwable) {}
        }

        com.example.vpnclient.core.KpcToast.makeText(context, strings["toast_invalid"], Toast.LENGTH_SHORT).show()
    }
    val qrCameraScannerLauncher = rememberLauncherForActivityResult(
        contract = ScanContract()
    ) { result ->
        val contents = result.contents?.trim()
        if (!contents.isNullOrBlank()) {
            importSingleConfig(contents)
        }
    }

    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            val options = ScanOptions().apply {
                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                setPrompt("Scan Config QR Code")
                setBeepEnabled(false)
                setOrientationLocked(false)
            }
            qrCameraScannerLauncher.launch(options)
        } else {
            com.example.vpnclient.core.KpcToast.makeText(context, "Camera permission is required to scan QR Code", Toast.LENGTH_SHORT).show()
        }
    }

    val qrGalleryPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        uri?.let { picked ->
            coroutineScope.launch {
                val decoded = withContext(Dispatchers.IO) { QrCodeHelper.decodeQrFromUri(context, picked) }
                if (!decoded.isNullOrBlank()) {
                    importSingleConfig(decoded)
                } else {
                    com.example.vpnclient.core.KpcToast.makeText(context, strings["toast_invalid"], Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        uri?.let { picked ->
            coroutineScope.launch {
                val importedResult = withContext(Dispatchers.IO) {
                    try {
                        val bytes = context.contentResolver.openInputStream(picked)?.use { stream ->
                            val bos = java.io.ByteArrayOutputStream()
                            val buf = ByteArray(8192)
                            val maxBytes = 2 * 1024 * 1024
                            var total = 0
                            while (total < maxBytes) {
                                val r = stream.read(buf, 0, minOf(buf.size, maxBytes - total))
                                if (r <= 0) break
                                bos.write(buf, 0, r)
                                total += r
                            }
                            bos.toByteArray()
                        } ?: return@withContext null
                        val content = String(bytes, Charsets.UTF_8).trimStart('\uFEFF').trim()
                        if (com.example.vpnclient.core.OpenVpnEngine.isOpenVpnProfile(content) ||
                            ConfigParser.isWireGuardIniConfig(content) ||
                            ConfigParser.isDnsTunnelTomlOrJson(content) ||
                            ConfigParser.parse(content) != null
                        ) {
                            return@withContext content to emptyList<ServerNode>()
                        }
                        val nodes = mutableListOf<ServerNode>()
                        val baseTs = System.currentTimeMillis()
                        content.lines().forEachIndexed { idx, line ->
                            val trimmed = line.trim()
                            if (trimmed.isNotBlank()) {
                                val parsed = ConfigParser.parse(trimmed)
                                if (parsed != null) {
                                    val flag = GeoIpHelper.detectFlagFast(parsed.server, parsed.name, trimmed)
                                    nodes.add(
                                        ServerNode(
                                            id = "${baseTs}_${idx}_${trimmed.hashCode()}",
                                            name = parsed.name,
                                            address = parsed.server,
                                            port = parsed.port,
                                            protocol = parsed.protocol,
                                            rawConfig = trimmed,
                                            countryFlag = flag
                                        )
                                    )
                                }
                            }
                        }
                        "" to nodes
                    } catch (_: Throwable) {
                        null
                    }
                }
                if (importedResult == null) {
                    com.example.vpnclient.core.KpcToast.makeText(context, strings["toast_invalid"], Toast.LENGTH_SHORT).show()
                } else if (importedResult.first.isNotEmpty()) {
                    importSingleConfig(importedResult.first)
                } else {
                    val newNodes = importedResult.second
                    if (newNodes.isNotEmpty()) {
                        servers.addAll(newNodes)
                        selectedServerId = newNodes.last().id
                        LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, selectedServerId)
                        LocalSettings.saveServers(context, servers.toList())
                    }
                    com.example.vpnclient.core.KpcToast.makeText(context, "${newNodes.size} ${strings["toast_imported"]}", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    var triggerStartVpn by remember { mutableStateOf(false) }
    val vpnLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            triggerStartVpn = true
        }
    }

    fun startActiveService() {
        val selected = servers.find { it.id == selectedServerId } ?: servers.firstOrNull()
        if (selected == null) {
            com.example.vpnclient.core.KpcToast.makeText(context, strings["no_server_selected"], Toast.LENGTH_SHORT).show()
            return
        }

        if (currentServiceMode == ServiceMode.VPN) {
            val vpnIntent = VpnService.prepare(context)
            if (vpnIntent != null) {
                vpnLauncher.launch(vpnIntent)
                return
            }
        }

        
    TunnelVpnService.start(context, selected.rawConfig, bypassDomestic)
        isConnected = true
    }

    LaunchedEffect(triggerStartVpn) {
        if (triggerStartVpn) {
            triggerStartVpn = false
            startActiveService()
        }
    }

    fun stopActiveService() {
        TunnelVpnService.stop(context)
        isConnected = false
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startActiveService()
        } else {
            isConnected = false
        }
    }

    val pingingMap = remember { mutableStateMapOf<String, Boolean>() }
    fun pingSingleServer(target: ServerNode, resolvedFlag: String? = null, forceFlagRefresh: Boolean = false) {
        if (pingingMap[target.id] == true) return
        pingingMap[target.id] = true
        coroutineScope.launch {
            try {
                val (delayMs, bestFlag) = withContext(Dispatchers.IO) {
                    val d = PingHelper.measureRealDelay(target.address, target.port, target.rawConfig)
                    val f = GeoIpHelper.resolveCountryFlag(target.address, target.name, target.rawConfig, target.port, forceOnline = true)
                    if (f != GeoIpHelper.GLOBE_EMOJI) {
                        GeoIpHelper.markServerResolvedEndpoint(target.id, target.address, target.port)
                    }
                    d to f
                }
                val idx = servers.indexOfFirst { it.id == target.id }
                if (idx != -1) {
                    servers[idx] = servers[idx].copy(pingMs = delayMs, countryFlag = bestFlag)
                    LocalSettings.saveServers(context, servers.toList())
                }
            } finally {
                pingingMap[target.id] = false
            }
        }
    }

    fun triggerPingAll() {
        if (isTestingPings || servers.isEmpty()) return
        isTestingPings = true
        val snapshot = servers.toList()
        snapshot.forEach { pingingMap[it.id] = true }
        coroutineScope.launch {
            try {
                for (node in snapshot) {
                    val (delayMs, bestFlag) = withContext(Dispatchers.IO) {
                        val d = PingHelper.measureRealDelay(node.address, node.port, node.rawConfig)
                        val f = GeoIpHelper.resolveCountryFlag(node.address, node.name, node.rawConfig, node.port, forceOnline = true)
                        d to f
                    }
                    val idx = servers.indexOfFirst { it.id == node.id }
                    if (idx != -1) {
                        servers[idx] = servers[idx].copy(pingMs = delayMs, countryFlag = bestFlag)
                    }
                    pingingMap[node.id] = false
                }
                LocalSettings.saveServers(context, servers.toList())
            } finally {
                snapshot.forEach { pingingMap[it.id] = false }
                isTestingPings = false
            }
        }
    }

    ModalNavigationDrawer(
        drawerState = drawerState,
        drawerContent = {
            // drawer-dead-vip-cleaned
      val toolsArrowDeg by animateFloatAsState(
        targetValue = if (isToolsMenuExpanded) 180f else 0f,
        animationSpec = tween(durationMillis = 200),
        label = "toolsArrowDeg"
      )
            ModalDrawerSheet(
                drawerContainerColor = when {
                    AppTheme.isKeepTheme -> KeepThemePalette.ObsidianDeep
                    AppTheme.isLight -> Color(0xFFEEF3F8)
                    else -> Color(0xFF060A13)
                },
                drawerShape = RoundedCornerShape(topEnd = 22.dp, bottomEnd = 22.dp),
                modifier = Modifier
                    .width(274.dp)
                    .then(
                        if (AppTheme.isKeepTheme) Modifier.border(
                            width = 1.1.dp,
                            brush = Brush.verticalGradient(
                                listOf(
                                    KeepThemePalette.SacredGold.copy(alpha = 0.72f),
                                    KeepThemePalette.RoyalAmethyst.copy(alpha = 0.75f),
                                    KeepThemePalette.AuroraCyan.copy(alpha = 0.55f)
                                )
                            ),
                            shape = RoundedCornerShape(topEnd = 22.dp, bottomEnd = 22.dp)
                        ) else if (!AppTheme.isLight) Modifier.border(
                            width = 0.9.dp,
                            brush = Brush.verticalGradient(
                                listOf(Color(0x4406B6D4), Color(0xFF1E2D45), Color(0x336366F1))
                            ),
                            shape = RoundedCornerShape(topEnd = 22.dp, bottomEnd = 22.dp)
                        ) else Modifier
                    )
            ) {
                @Composable
                fun DrawerSculptedRow(
                    label: String,
                    icon: ImageVector? = null,
                    colorStart: Color = Color(0xFF06B6D4),
                    colorEnd: Color = Color(0xFF6366F1),
                    selected: Boolean = false,
                    customLeading: (@Composable () -> Unit)? = null,
                    trailing: (@Composable () -> Unit)? = null,
                    onClick: () -> Unit
                ) {
                    val rowShape = RoundedCornerShape(13.dp)
                    val rowBg = when {
                        selected && AppTheme.isKeepTheme -> Brush.horizontalGradient(
                            listOf(KeepThemePalette.CardSelectedTop, Color(0xFF1A1240))
                        )
                        selected && AppTheme.isLight -> Brush.horizontalGradient(
                            listOf(Color(0xFFE0F2FE), Color(0xFFEEF6FF))
                        )
                        selected -> Brush.horizontalGradient(
                            listOf(Color(0xFF13243B), Color(0xFF0E1A2E))
                        )
                        AppTheme.isKeepTheme -> Brush.horizontalGradient(
                            listOf(Color(0x88130D2E), Color(0x660B0720))
                        )
                        AppTheme.isLight -> Brush.horizontalGradient(
                            listOf(Color(0xFFF6F9FD), Color(0xFFEEF4FA))
                        )
                        else -> Brush.horizontalGradient(
                            listOf(Color(0xFF0D1524), Color(0xFF0A111D))
                        )
                    }
                    val rowBorder = when {
                        selected && AppTheme.isKeepTheme -> KeepThemePalette.SacredGold.copy(alpha = 0.75f)
                        selected -> colorStart.copy(alpha = 0.65f)
                        AppTheme.isKeepTheme -> KeepThemePalette.BorderAmethyst.copy(alpha = 0.55f)
                        AppTheme.isLight -> Color(0xFFD5E1EE)
                        else -> Color(0xFF1B2940)
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(rowShape)
                            .background(rowBg)
                            .border(width = if (selected) 1.dp else 0.75.dp, color = rowBorder, shape = rowShape)
                            .clickable { onClick() }
                            .padding(horizontal = 9.dp, vertical = 7.5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        if (customLeading != null) {
                            customLeading()
                        } else if (icon != null) {
                            Settings3DIconOrb(
                                icon = icon,
                                colorStart = colorStart,
                                colorEnd = colorEnd,
                                size = 30.dp,
                                iconSize = 16.dp
                            )
                        }
                        Text(
                            text = label,
                            color = if (selected) (if (AppTheme.isKeepTheme) KeepThemePalette.SacredGoldSoft else AppTheme.GrayLight) else AppTheme.GrayLight,
                            fontSize = 12.2.sp,
                            fontWeight = if (selected) FontWeight.ExtraBold else FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        if (trailing != null) {
                            trailing()
                        }
                    }
                }

                @Composable
                fun DrawerSectionTitle(text: String, accent: Color) {
                    Text(
                        text = text,
                        color = accent,
                        fontSize = 9.5.sp,
                        fontWeight = FontWeight.Black,
                        letterSpacing = 0.6.sp,
                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp)
                    )
                }

                Column(
                    modifier = Modifier
                        .fillMaxHeight()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 11.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    // Sculpted Brand Header Card
                    Settings3DCard(
                        accent = if (AppTheme.isKeepTheme) KeepThemePalette.SacredGold else Color(0xFF06B6D4)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            if (AppTheme.isKeepTheme) {
                                KeepThemeFlowerMedallionMini(modifier = Modifier.size(38.dp))
                            } else {
                                Settings3DIconOrb(
                                    icon = Icons.Rounded.Shield,
                                    colorStart = Color(0xFF06B6D4),
                                    colorEnd = Color(0xFF6366F1),
                                    size = 38.dp,
                                    iconSize = 20.dp
                                )
                            }
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = "KeepConnect Pro",
                                    color = if (AppTheme.isKeepTheme) KeepThemePalette.SacredGoldSoft else AppTheme.GrayLight,
                                    fontSize = 13.8.sp,
                                    fontWeight = FontWeight.Black
                                )
                                Text(
                                    text = if (isConnected) (if (isFa) "متصل • ${CoreBridge.activeEngineLabel}" else "Connected • ${CoreBridge.activeEngineLabel}")
                                    else (if (isFa) "مرکز کنترل شبکه و ابزارها" else "Multi-Core VPN & Toolkit"),
                                    color = if (isConnected) Color(0xFF34D399) else AppTheme.GrayMuted,
                                    fontSize = 9.6.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }

                    // Card 1: Main Control & Network
                    Settings3DCard(accent = Color(0xFF06B6D4)) {
                        DrawerSectionTitle(
                            text = if (isFa) "تنظیمات و شبکه" else "CONTROL & NETWORK",
                            accent = Color(0xFF06B6D4)
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            DrawerSculptedRow(
                                label = if (isFa) "\u062a\u0646\u0638\u06cc\u0645\u0627\u062a" else "Settings",
                                icon = Icons.Rounded.Tune,
                                colorStart = Color(0xFF06B6D4),
                                colorEnd = Color(0xFF0D9488),
                                selected = currentTab == 1
                            ) {
                                currentTab = 1
                                coroutineScope.launch { drawerState.close() }
                            }
                            DrawerSculptedRow(
                                label = if (isFa) "\u062a\u0641\u06a9\u06cc\u06a9 \u0628\u0631\u0646\u0627\u0645\u0647\u200c\u0647\u0627 (Split Tunnel)" else "Split Tunneling",
                                icon = Icons.AutoMirrored.Rounded.AltRoute,
                                colorStart = Color(0xFF38BDF8),
                                colorEnd = Color(0xFF2563EB)
                            ) {
                                coroutineScope.launch { drawerState.close() }
                                showAppFilterDialog = true
                            }
                            DrawerSculptedRow(
                                label = if (isFa) "\u062a\u0646\u0638\u06cc\u0645\u0627\u062a \u0645\u0633\u06cc\u0631\u06cc\u0627\u0628\u06cc (Routing)" else "Routing Setting",
                                icon = Icons.Rounded.Lan,
                                colorStart = Color(0xFF14B8A6),
                                colorEnd = Color(0xFF0F766E)
                            ) {
                                coroutineScope.launch { drawerState.close() }
                                showRoutingSettingDialog = true
                            }
                            DrawerSculptedRow(
                                label = if (isFa) "\u0645\u062f\u06cc\u0631\u06cc\u062a \u0627\u0634\u062a\u0631\u0627\u06a9\u200c\u0647\u0627 (Subscription)" else "Subscription Group Setting",
                                icon = Icons.Rounded.CloudSync,
                                colorStart = Color(0xFF10B981),
                                colorEnd = Color(0xFF059669)
                            ) {
                                coroutineScope.launch { drawerState.close() }
                                showSubscriptionDialog = true
                            }
                            DrawerSculptedRow(
                                label = if (isFa) "\u06af\u0632\u0627\u0631\u0634 \u0633\u06cc\u0633\u062a\u0645 (KeepLog)" else "KeepLog",
                                icon = Icons.Rounded.MonitorHeart,
                                colorStart = Color(0xFF2DD4BF),
                                colorEnd = Color(0xFF0284C7)
                            ) {
                                coroutineScope.launch { drawerState.close() }
                                AppLogger.init(context)
                                AppLogger.showLogDialog = true
                            }
                        }
                    }

                    // Card 2: Expandable Pro Tools Deck
                    Settings3DCard(accent = Color(0xFF10B981)) {
                        DrawerSculptedRow(
                            label = if (isFa) "\u0627\u0628\u0632\u0627\u0631\u0647\u0627 (Tools)" else "Tools",
                            icon = Icons.Rounded.Handyman,
                            colorStart = Color(0xFF10B981),
                            colorEnd = Color(0xFF06B6D4),
                            selected = isToolsMenuExpanded,
                            trailing = {
                                Icon(
                                    Icons.Default.KeyboardArrowDown,
                                    contentDescription = "Expand Tools",
                                    tint = AppTheme.GrayMuted,
                                    modifier = Modifier.size(18.dp).rotate(toolsArrowDeg)
                                )
                            }
                        ) {
                            isToolsMenuExpanded = !isToolsMenuExpanded
                        }
                        AnimatedVisibility(
                            visible = isToolsMenuExpanded,
                            enter = expandVertically(tween(180)) + fadeIn(tween(150)),
                            exit = shrinkVertically(tween(150)) + fadeOut(tween(120))
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(top = 2.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                DrawerSculptedRow(
                                    label = if (isFa) "\u06a9\u0627\u0646\u0641\u06cc\u06af \u0631\u0627\u06cc\u06af\u0627\u0646 (KeepConfig)" else "Free Configs (KeepConfig)",
                                    icon = Icons.Rounded.Bolt,
                                    colorStart = Color(0xFF14B8A6),
                                    colorEnd = Color(0xFF0284C7)
                                ) {
                                    coroutineScope.launch { drawerState.close() }
                                    showKeepConfigSheet = true
                                }
                                DrawerSculptedRow(
                                    label = if (isFa) "\u0647\u0633\u062a\u0647 \u0622\u0632\u0627\u062f (FreeCore)" else "FreeCore",
                                    icon = Icons.Rounded.Public,
                                    colorStart = Color(0xFF22C55E),
                                    colorEnd = Color(0xFF059669)
                                ) {
                                    coroutineScope.launch { drawerState.close() }
                                    showFreeConfigFinderDialog = true
                                }
                                DrawerSculptedRow(
                                    label = if (isFa) "Firefox VPN (\u0631\u0627\u06cc\u06af\u0627\u0646 \u0645\u0648\u0632\u06cc\u0644\u0627)" else "Firefox VPN (Mozilla)",
                                    colorStart = Color(0xFFFF7139),
                                    colorEnd = Color(0xFF0060DF),
                                    customLeading = { FirefoxOfficialLogo(modifier = Modifier.size(30.dp)) }
                                ) {
                                    coroutineScope.launch { drawerState.close() }
                                    showFirefoxVpnDialog = true
                                }
                                DrawerSculptedRow(
                                    label = "Opera / Riseup / SSH",
                                    icon = Icons.Rounded.Language,
                                    colorStart = Color(0xFFF97316),
                                    colorEnd = Color(0xFFEA580C)
                                ) {
                                    coroutineScope.launch { drawerState.close() }
                                    extraServicesInitialTab = 0
                                    showExtraServicesHubDialog = true
                                }
                                DrawerSculptedRow(
                                    label = if (isFa) "\u0627\u0634\u062a\u0631\u0627\u06a9 \u0631\u0648\u06cc WiFi (Hotspot)" else "Share on WiFi (Hotspot)",
                                    icon = Icons.Rounded.WifiTethering,
                                    colorStart = Color(0xFF38BDF8),
                                    colorEnd = Color(0xFF0284C7)
                                ) {
                                    coroutineScope.launch { drawerState.close() }
                                    showWifiShareDialog = true
                                }
                                DrawerSculptedRow(
                                    label = if (isFa) "\u062a\u0631\u0645\u06cc\u0646\u0627\u0644" else "Terminal",
                                    icon = Icons.Rounded.Terminal,
                                    colorStart = Color(0xFF10B981),
                                    colorEnd = Color(0xFF047857)
                                ) {
                                    coroutineScope.launch { drawerState.close() }
                                    showTerminalDialog = true
                                }
                                DrawerSculptedRow(
                                    label = if (isFa) "\u0622\u0632\u0645\u0627\u06cc\u0634\u06af\u0627\u0647 \u0627\u0633\u06a9\u0646\u0631 (\u06f7 \u0627\u0628\u0632\u0627\u0631)" else "Pro Scanner Lab (7 Tools)",
                                    icon = Icons.Rounded.Radar,
                                    colorStart = Color(0xFF06B6D4),
                                    colorEnd = Color(0xFF6366F1)
                                ) {
                                    coroutineScope.launch { drawerState.close() }
                                    showScannerSuiteDialog = true
                                }
                                DrawerSculptedRow(
                                    label = if (isFa) "\u0631\u0627\u0647\u200c\u0627\u0646\u062f\u0627\u0632 \u062e\u0648\u062f\u06a9\u0627\u0631 VPS" else "VPS Auto-Deployer (SSH)",
                                    icon = Icons.Rounded.RocketLaunch,
                                    colorStart = Color(0xFF0EA5E9),
                                    colorEnd = Color(0xFF2563EB)
                                ) {
                                    coroutineScope.launch { drawerState.close() }
                                    showVpsDeployDialog = true
                                }
                                DrawerSculptedRow(
                                    label = if (isFa) "\u0622\u067e\u062f\u06cc\u062a GeoIP \u0648 \u062a\u0631\u0627\u0641\u06cc\u06a9" else "GeoData & Traffic",
                                    icon = Icons.Rounded.DataUsage,
                                    colorStart = Color(0xFFF59E0B),
                                    colorEnd = Color(0xFFEA580C)
                                ) {
                                    coroutineScope.launch { drawerState.close() }
                                    showGeoTrafficDialog = true
                                }
                            }
                        }
                    }

                    // Card 3: System & Updates
                    Settings3DCard(accent = Color(0xFFF59E0B)) {
                        DrawerSectionTitle(
                            text = if (isFa) "سیستم و پشتیبانی" else "SYSTEM & UPDATES",
                            accent = Color(0xFFF59E0B)
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            DrawerSculptedRow(
                                label = if (isFa) "\u0628\u0631\u0631\u0633\u06cc \u0628\u0631\u0648\u0632\u0631\u0633\u0627\u0646\u06cc" else "Check for Update",
                                icon = Icons.Rounded.SystemUpdate,
                                colorStart = Color(0xFF38BDF8),
                                colorEnd = Color(0xFF0284C7)
                            ) {
                                coroutineScope.launch { drawerState.close() }
                                showCheckUpdateDialog = true
                            }
                            DrawerSculptedRow(
                                label = if (isFa) "\u067e\u0634\u062a\u06cc\u0628\u0627\u0646\u200c\u06af\u06cc\u0631\u06cc \u0648 \u0628\u0627\u0632\u06cc\u0627\u0628\u06cc" else "Backup and Restore",
                                icon = Icons.Rounded.SettingsBackupRestore,
                                colorStart = Color(0xFF64748B),
                                colorEnd = Color(0xFF475569)
                            ) {
                                coroutineScope.launch { drawerState.close() }
                                showBackupRestoreDialog = true
                            }
                            DrawerSculptedRow(
                                label = if (isFa) "\u062f\u0631\u0628\u0627\u0631\u0647 KeepConnect" else "About KeepConnect",
                                icon = Icons.Rounded.VerifiedUser,
                                colorStart = Color(0xFF14B8A6),
                                colorEnd = Color(0xFF059669)
                            ) {
                                coroutineScope.launch { drawerState.close() }
                                showAboutKeepConnectDialog = true
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                }
            }
        }
    ) {
        Scaffold(
            topBar = {
                val searchFocusRequester = remember { FocusRequester() }
                LaunchedEffect(showUniversalSearchDialog) {
                    if (showUniversalSearchDialog) {
                        try { searchFocusRequester.requestFocus() } catch (_: Throwable) {}
                    }
                }
                @Composable
                fun TopBarActionPill(onClick: () -> Unit, accentBorder: Boolean = false, content: @Composable () -> Unit) {
                    val isL = AppTheme.isLight
                    val isKt = AppTheme.isKeepTheme
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .padding(horizontal = 3.dp)
                            .size(36.dp)
                            .then(
                                if (isKt) Modifier.shadow(
                                    elevation = 7.dp,
                                    shape = RoundedCornerShape(11.dp),
                                    ambientColor = if (accentBorder) KeepThemePalette.SacredGold.copy(alpha = 0.5f) else KeepThemePalette.RoyalAmethyst.copy(alpha = 0.45f)
                                ) else Modifier
                            )
                            .clip(RoundedCornerShape(11.dp))
                            .background(
                                when {
                                    isKt -> if (accentBorder) Color(0xFF24184E) else Color(0xFF181136)
                                    isL -> Color.Transparent
                                    accentBorder -> Color(0xFF08222B)
                                    else -> Color(0xFF061726)
                                }
                            )
                            .then(
                                when {
                                    isKt -> Modifier.border(
                                        width = 0.95.dp,
                                        brush = Brush.verticalGradient(
                                            if (accentBorder) listOf(KeepThemePalette.SacredGold.copy(alpha = 0.8f), KeepThemePalette.AuroraCyan.copy(alpha = 0.55f))
                                            else listOf(Color.White.copy(alpha = 0.24f), KeepThemePalette.BorderAmethyst)
                                        ),
                                        shape = RoundedCornerShape(11.dp)
                                    )
                                    !isL -> Modifier.border(
                                        width = 0.8.dp,
                                        color = if (accentBorder) Color(0x552DD4BF) else Color(0xFF16334A),
                                        shape = RoundedCornerShape(10.dp)
                                    )
                                    else -> Modifier
                                }
                            )
                            .clickable { onClick() }
                    ) {
                        content()
                    }
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(if (AppTheme.isKeepTheme) Color.Transparent else AppTheme.PureBlack)
                ) {
                    TopAppBar(
                        title = {
                            if (showUniversalSearchDialog) {
                                Surface(
                                    color = AppTheme.SurfaceCard,
                                    shape = RoundedCornerShape(10.dp),
                                    border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFF0F766E)),
                                    modifier = Modifier.fillMaxWidth().padding(end = 10.dp).height(38.dp)
                                ) {
                                    Row(modifier = Modifier.fillMaxSize().padding(horizontal = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                                        Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
                                            if (serverSearchQuery.isEmpty()) {
                                                Text(if (isFa) "\u062c\u0633\u062a\u062c\u0648\u06cc \u06a9\u0627\u0646\u0641\u06cc\u06af\u200c\u0647\u0627\u060c \u062a\u0646\u0638\u06cc\u0645\u0627\u062a \u0648 \u0628\u062e\u0634\u200c\u0647\u0627..." else "Search configs, settings, sections...", color = AppTheme.GrayMuted, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                            }
                                            BasicTextField(
                                                value = serverSearchQuery,
                                                onValueChange = { serverSearchQuery = it },
                                                singleLine = true,
                                                textStyle = TextStyle(color = AppTheme.GrayLight, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold),
                                                cursorBrush = SolidColor(Color(0xFF2DD4BF)),
                                                modifier = Modifier.fillMaxWidth().focusRequester(searchFocusRequester)
                                            )
                                        }
                                        IconButton(
                                            onClick = { if (serverSearchQuery.isNotEmpty()) serverSearchQuery = "" else showUniversalSearchDialog = false },
                                            modifier = Modifier.size(26.dp)
                                        ) {
                                            Icon(Icons.Default.Close, contentDescription = "Close", tint = AppTheme.GrayLight, modifier = Modifier.size(16.dp))
                                        }
                                    }
                                }
                            } else {
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(8.dp))
                                        .clickable { showAboutKeepConnectDialog = true }
                                ) {
                                    KpcGraphicTitle(showBrandText = (currentTab == 0))
                                }
                            }
                        },
                        navigationIcon = {
                            Box(modifier = Modifier.padding(start = 6.dp)) {
                                if (showUniversalSearchDialog) {
                                    TopBarActionPill(onClick = { serverSearchQuery = ""; showUniversalSearchDialog = false }) {
                                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = AppTheme.GrayLight, modifier = Modifier.size(19.dp))
                                    }
                                } else if (currentTab != 0) {
                                    TopBarActionPill(onClick = { currentTab = 0 }) {
                                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = AppTheme.GrayLight, modifier = Modifier.size(19.dp))
                                    }
                                } else {
                                    TopBarActionPill(onClick = { coroutineScope.launch { drawerState.open() } }) {
                                        Icon(Icons.Rounded.Menu, contentDescription = "Menu", tint = AppTheme.GrayLight, modifier = Modifier.size(19.dp))
                                    }
                                }
                            }
                        },
                        actions = {
                            if (!showUniversalSearchDialog) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier.padding(end = 6.dp)
                                ) {
                                    TopBarActionPill(onClick = { serverSearchQuery = ""; showUniversalSearchDialog = true }) {
                                        Icon(Icons.Rounded.Search, contentDescription = "Search", tint = AppTheme.GrayLight, modifier = Modifier.size(19.dp))
                                    }
                                    if (currentTab == 0) {
                                        TopBarActionPill(onClick = { triggerPingAll() }, accentBorder = true) {
                                            KpcSpeedTestAllIcon(
                                                isTesting = isTestingPings,
                                                accentColor = AppTheme.AccentTeal,
                                                trackColor = AppTheme.GrayMuted,
                                                modifier = Modifier.size(19.dp)
                                            )
                                        }
                                        TopBarActionPill(onClick = { showAddProtocolSheet = true }) {
                                            Icon(Icons.Rounded.Add, contentDescription = "Add", tint = AppTheme.GrayLight, modifier = Modifier.size(20.dp))
                                        }
                                    }
                                }
                            }
                        },
                        colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent)
                    )

                }
            },
            containerColor = if (AppTheme.isKeepTheme) KeepThemePalette.ObsidianDeep else AppTheme.PureBlack        ) { padding ->
            Box(modifier = Modifier.fillMaxSize()) {
                if (AppTheme.isKeepTheme) {
                    KeepThemeSacredBackdrop(isConnected = isConnected, modifier = Modifier.fillMaxSize())
                }
                Box(modifier = Modifier.fillMaxSize().padding(padding)) {
                if (currentTab == 0) {
                    val pinnedServerIds = remember {
                        val rawPinned = LocalSettings.getString(context, "pinned_server_ids", "")
                        mutableStateListOf<String>().apply {
                            rawPinned.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(it) }
                        }
                    }
                    val isMarkMode = markedServerIds.isNotEmpty()
                    val serverListState = androidx.compose.foundation.lazy.rememberLazyListState()
                    var prevServersCount by remember { mutableStateOf(servers.size) }

                    fun savePinnedIds() = LocalSettings.setString(context, "pinned_server_ids", pinnedServerIds.joinToString(","))

                    fun togglePinForServer(serverId: String) {
                        if (pinnedServerIds.contains(serverId)) pinnedServerIds.remove(serverId) else pinnedServerIds.add(0, serverId)
                        savePinnedIds()
                        val pinnedSet = pinnedServerIds.toSet()
                        val reordered = servers.sortedWith(
                            compareByDescending<ServerNode> { pinnedSet.contains(it.id) }
                                .thenBy { if (pinnedSet.contains(it.id)) pinnedServerIds.indexOf(it.id) else Int.MAX_VALUE }
                        )
                        servers.clear(); servers.addAll(reordered)
                        LocalSettings.saveServers(context, servers)
                    }

                    val hapticFeedback = LocalHapticFeedback.current
                    val activeLayoutDir = LocalLayoutDirection.current
                    val isRtlGrid = activeLayoutDir == LayoutDirection.Rtl
                    var listWidthPx by remember { mutableFloatStateOf(0f) }
                    var listHeightPx by remember { mutableFloatStateOf(0f) }
                    var draggingServerId by remember { mutableStateOf<String?>(null) }
                    var dragFingerX by remember { mutableFloatStateOf(0f) }
                    var dragFingerY by remember { mutableFloatStateOf(0f) }
                    var dragStartFingerX by remember { mutableFloatStateOf(0f) }
                    var dragStartFingerY by remember { mutableFloatStateOf(0f) }
                    var dragGrabOffsetX by remember { mutableFloatStateOf(0f) }
                    var dragGrabOffsetY by remember { mutableFloatStateOf(0f) }
                    var didDragMove by remember { mutableStateOf(false) }
                    var lastSwapMs by remember { mutableLongStateOf(0L) }

                    val filteredServers: List<ServerNode> = remember(
                        servers.toList(), serverSearchQuery
                    ) {
                        val q = serverSearchQuery.trim().lowercase()
                        if (q.isEmpty()) servers.toList()
                        else servers.filter {
                            if (it.isVipLocked) {
                                it.name.lowercase().contains(q) || it.protocol.lowercase().contains(q)
                            } else {
                                it.name.lowercase().contains(q) || it.address.lowercase().contains(q) ||
                                    it.protocol.lowercase().contains(q) || it.port.toString().contains(q) || it.rawConfig.lowercase().contains(q)
                            }
                        }
                    }
                    val displayedServers = remember(filteredServers, kpcServerFilterMode) {
                        filteredServers.filter {
                            when (kpcServerFilterMode) { 1 -> it.pingMs > 0; 2 -> it.pingMs <= 0; else -> true }
                        }
                    }
                    val latestDisplayedState = rememberUpdatedState(displayedServers)
                    val latestTwoColState = rememberUpdatedState(useTwoColumnLayout)
                    val latestRtlState = rememberUpdatedState(isRtlGrid)

                    LaunchedEffect(servers.size) {
                        if (servers.size > prevServersCount && displayedServers.isNotEmpty()) {
                            val targetIdx = if (useTwoColumnLayout) ((displayedServers.size - 1) / 2).coerceAtLeast(0)
                            else (displayedServers.size - 1).coerceAtLeast(0)
                            try { serverListState.animateScrollToItem(targetIdx) } catch (_: Throwable) {}
                        }
                        prevServersCount = servers.size
                    }

                    fun moveServerInList(fromId: String, toId: String): Boolean {
                        if (fromId == toId) return false
                        val fromIdx = servers.indexOfFirst { it.id == fromId }
                        val toIdx = servers.indexOfFirst { it.id == toId }
                        if (fromIdx < 0 || toIdx < 0 || fromIdx == toIdx) return false
                        val moved = servers.removeAt(fromIdx)
                        servers.add(toIdx, moved)
                        return true
                    }

                    fun findServerHitAt(x: Float, y: Float): Triple<String, Float, Float>? {
                        val curList = latestDisplayedState.value
                        val twoCol = latestTwoColState.value
                        val rtl = latestRtlState.value
                        val visible = serverListState.layoutInfo.visibleItemsInfo
                        if (visible.isEmpty() || curList.isEmpty()) return null
                        val rowInfo = visible.firstOrNull { y >= it.offset && y <= (it.offset + it.size) }
                            ?: visible.minByOrNull { kotlin.math.abs((it.offset + it.size / 2f) - y) }
                            ?: return null
                        return if (twoCol) {
                            val halfW = (listWidthPx / 2f).coerceAtLeast(1f)
                            var col = if (rtl) (if (x < halfW) 1 else 0) else (if (x >= halfW) 1 else 0)
                            var idx = rowInfo.index * 2 + col
                            if (idx >= curList.size) {
                                col = 0
                                idx = rowInfo.index * 2
                            }
                            val srv = curList.getOrNull(idx) ?: return null
                            val left = if (rtl) (if (col == 0) halfW else 0f) else (if (col == 1) halfW else 0f)
                            Triple(srv.id, left, rowInfo.offset.toFloat())
                        } else {
                            val srv = curList.getOrNull(rowInfo.index) ?: return null
                            Triple(srv.id, 0f, rowInfo.offset.toFloat())
                        }
                    }

                    fun tryReorderAtFinger() {
                        val activeId = draggingServerId ?: return
                        val now = System.currentTimeMillis()
                        if (now - lastSwapMs < 110L) return
                        val hit = findServerHitAt(dragFingerX, dragFingerY) ?: return
                        if (hit.first != activeId) {
                            if (moveServerInList(activeId, hit.first)) {
                                lastSwapMs = now
                                didDragMove = true
                                hapticFeedback.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            }
                        }
                    }

                    LaunchedEffect(draggingServerId) {
                        while (draggingServerId != null) {
                            val edgeMargin = 68f
                            val scrollDelta = when {
                                dragFingerY < edgeMargin && serverListState.canScrollBackward -> -20f
                                listHeightPx > 0f && dragFingerY > (listHeightPx - edgeMargin) && serverListState.canScrollForward -> 20f
                                else -> 0f
                            }
                            if (scrollDelta != 0f) {
                                val consumed = serverListState.scrollBy(scrollDelta)
                                if (consumed != 0f) {
                                    tryReorderAtFinger()
                                }
                            }
                            delay(24)
                        }
                    }

                    @Composable
                    fun StandardServerCardItem(server: ServerNode, compactMode: Boolean, modifier: Modifier = Modifier) {
                        val isSelected = selectedServerId == server.id
                        val isBeingDragged = draggingServerId == server.id
                        val isMarked = markedServerIds.contains(server.id)
                        val isPinned = pinnedServerIds.contains(server.id)
                        val parsedMeta = remember(server.rawConfig) { ConfigParser.parse(server.rawConfig) }
                        val protocolBadge = remember(parsedMeta, server.protocol, server.rawConfig) {
                            val pLow = (parsedMeta?.protocol ?: server.protocol).trim().lowercase()
                            val modeLow = (parsedMeta?.mode ?: "").trim().lowercase()
                            when {
                                pLow == "aether" || pLow == "gool" || pLow == "tor-only" -> when {
                                    parsedMeta?.aetherTorMode == "tor-only" || pLow == "tor-only" -> "TOR"
                                    modeLow == "wiw" || modeLow == "warp-in-warp" -> "WIW"
                                    modeLow == "mim" || modeLow == "masque-in-masque" -> "MIM"
                                    modeLow == "gool" || modeLow == "wg-over-masque" || pLow == "gool" -> "GOOL"
                                    modeLow == "wg" || modeLow == "wireguard" -> "WARP"
                                    else -> "MASQUE"
                                }
                                pLow in listOf("masque-h2", "masque-http2", "masque", "warp-masque") -> "MASQUE"
                                pLow == "psiphon-only" || modeLow == "psiphon-only" -> "PSIPHON"
                                pLow in listOf("warp-psiphon", "psiphon", "cfon", "oblivion") -> "WARP-PSI"
                                pLow in listOf("hysteria2", "hy2", "hysteria") -> "HY2"
                                pLow in listOf("tuic", "tuicv5") -> "TUIC"
                                pLow in listOf("wireguard", "wg") -> "WG"
                                pLow in listOf("firefoxvpn", "fxvpn", "ffvpn") -> "FIREFOX"
                                pLow == "operavpn" -> "OPERA"
                                pLow == "ssh" -> "SSH"
                                pLow in listOf("openvpn", "ovpn") -> "OPENVPN"
                                pLow in listOf("amneziawg", "awg") -> "AWG"
                                pLow in listOf("shadowsocks", "ss") -> "SS"
                                pLow in listOf("domainfronting", "df", "mitm", "mitm-df") -> "MITM-DF"
                                pLow in listOf("serverless", "iran-serverless") -> "SERVERLESS"
                                pLow in listOf("masterdns", "masterdnsvpn", "mdns") -> "MASTERDNS"
                                pLow in listOf("stormdns", "cottendns", "whitedns", "soar") -> "STORMDNS"
                                pLow in listOf("proxychain", "chain") -> "CHAIN"
                                else -> pLow.uppercase().ifBlank { "VLESS" }
                            }
                        }
                        val coreBadge = remember(server.rawConfig, selectedCoreEngine) {
                            CoreBridge.resolveTargetEngineLabel(server.rawConfig.ifBlank { "" })
                        }
                        val securityBadge = remember(parsedMeta, server.protocol, server.rawConfig) {
                            val pLow = (parsedMeta?.protocol ?: server.protocol).trim().lowercase()
                            val modeLow = (parsedMeta?.mode ?: "").trim().lowercase()
                            val sec = (parsedMeta?.security ?: "").trim().uppercase()
                            val rawTrim = server.rawConfig.trim()
                            when {
                                rawTrim.startsWith("{") && rawTrim.endsWith("}") -> when {
                                    rawTrim.contains("\"reality\"", ignoreCase = true) -> "REALITY"
                                    rawTrim.contains("\"tls\"", ignoreCase = true) -> "TLS"
                                    else -> ""
                                }
                                sec == "REALITY" -> "REALITY"
                                sec == "TLS" || sec == "XTLS" -> "TLS"
                                pLow in listOf("firefoxvpn", "fxvpn", "ffvpn", "hysteria2", "hy2", "hysteria", "tuic", "tuicv5", "ssh3", "trusttunnel", "tt", "slipstream", "serverless", "iran-serverless", "domainfronting", "df", "mitm", "mitm-df") -> "TLS"
                                pLow in listOf("aether", "gool", "masque", "masque-h2", "masque-http2", "warp-masque") ->
                                    if (modeLow == "wg" || modeLow == "wireguard") "NOISE" else "TLS"
                                pLow in listOf("wireguard", "wg", "amneziawg", "awg", "warp", "warp-psiphon", "dnstt", "dnst", "noizdns") -> "NOISE"
                                pLow in listOf("stormdns", "cottendns", "whitedns", "soar", "masterdns", "masterdnsvpn", "mdns", "vaydns", "slipnet", "slipnet-enc") ->
                                    com.example.vpnclient.core.DnsTunnelLocalProxy.encryptionLabel(parsedMeta?.encryption ?: "5").uppercase()
                                pLow in listOf("shadowsocks", "ss") -> "AEAD"
                                pLow == "psiphon-only" || modeLow == "psiphon-only" -> "OSSH"
                                sec.isNotBlank() && sec != "NONE" -> sec
                                else -> ""
                            }
                        }
                        val extraBadge = remember(parsedMeta, server.protocol, server.rawConfig, protocolBadge, coreBadge, securityBadge) {
                            val pLow = (parsedMeta?.protocol ?: server.protocol).trim().lowercase()
                            val modeLow = (parsedMeta?.mode ?: "").trim().lowercase()
                            val rawTrim = server.rawConfig.trim()
                            val candidate = when {
                                rawTrim.startsWith("{") && rawTrim.endsWith("}") -> when {
                                    rawTrim.contains("\"echConfigList\"", true) || rawTrim.contains("\"ech\"", true) -> "ECH"
                                    rawTrim.contains("\"finalmask\"", true) -> "FINALMASK"
                                    rawTrim.contains("\"fragment\"", true) -> "FRAG"
                                    rawTrim.contains("xtls-rprx-vision", true) -> "VISION"
                                    else -> ""
                                }
                                parsedMeta?.ech?.isNotBlank() == true -> "ECH"
                                parsedMeta?.flow?.contains("vision", ignoreCase = true) == true -> "VISION"
                                parsedMeta?.encryption?.contains("mlkem", ignoreCase = true) == true -> "ML-KEM"
                                parsedMeta?.finalMaskJson?.isNotBlank() == true -> "FINALMASK"
                                parsedMeta?.tcpMaskType?.isNotBlank() == true && !parsedMeta.tcpMaskType.equals("none", ignoreCase = true) -> "FRAG"
                                parsedMeta?.dialMode?.contains("oob", ignoreCase = true) == true -> "OOB"
                                parsedMeta?.tcpHeaderType.equals("http", ignoreCase = true) -> "HTTP-OBFS"
                                pLow in listOf("hysteria2", "hy2", "hysteria") -> when {
                                    parsedMeta?.hy2Obfs.equals("salamander", true) || parsedMeta?.hy2ObfsPassword?.isNotBlank() == true -> "SALAMANDER"
                                    parsedMeta?.hy2PortHopping?.isNotBlank() == true -> "UDPHOP"
                                    else -> "H3"
                                }
                                pLow in listOf("tuic", "tuicv5") -> (parsedMeta?.mode?.ifBlank { "BBR" } ?: "BBR").uppercase()
                                pLow in listOf("aether", "gool", "tor-only", "masque", "masque-h2", "masque-http2", "warp-masque") -> when {
                                    parsedMeta?.aetherTorMode == "tor-only" || pLow == "tor-only" -> if (parsedMeta?.aetherTorBridgeMode == "always" || parsedMeta?.aetherTorBridges?.isNotBlank() == true) "OBFS4" else "BRIDGEDB"
                                    parsedMeta?.aetherTorMode == "tor-reverse" -> "TOR-REV"
                                    parsedMeta?.aetherTorMode == "tor" -> "TOR"
                                    modeLow.contains("h2") || pLow in listOf("masque-h2", "masque-http2") || parsedMeta?.alpn?.contains("h2", true) == true -> "H2"
                                    modeLow == "masque" || parsedMeta?.alpn?.contains("h3", true) == true -> "H3"
                                    else -> ""
                                }
                                pLow in listOf("firefoxvpn", "fxvpn", "ffvpn") -> if (modeLow == "h1") "H1-TLS" else "H2-TLS"
                                pLow in listOf("openvpn", "ovpn") -> "${(parsedMeta?.ovpnProto ?: "UDP").uppercase()}/${(parsedMeta?.ovpnCipher ?: "GCM").replace("AES-256-", "").replace("AES-128-", "128-")}"
                                pLow in listOf("amneziawg", "awg") -> when {
                                    parsedMeta?.awgRandomTrailers == true || parsedMeta?.awgDisableCookies == true -> "AWG3.1"
                                    parsedMeta?.awgHeaderProtectionKey?.isNotBlank() == true || parsedMeta?.awgContentPaddingAddition?.isNotBlank() == true -> "AWG3"
                                    (parsedMeta?.awgJc ?: 0) > 0 || (parsedMeta?.awgS1 ?: 0) > 0 -> "JC${parsedMeta?.awgJc ?: 4}"
                                    else -> "OBFS"
                                }
                                pLow in listOf("serverless", "iran-serverless") -> if (modeLow.contains("oob") || parsedMeta?.spiderX.equals("oob", true)) "OOB" else "FRAG"
                                pLow in listOf("domainfronting", "df", "mitm", "mitm-df") -> if (modeLow == "local-proxy") "FRAG" else "MITM"
                                pLow in listOf("warp-psiphon", "psiphon", "cfon", "oblivion") -> (parsedMeta?.spiderX?.ifBlank { parsedMeta.serviceName } ?: "DE").uppercase()
                                pLow == "psiphon-only" || modeLow == "psiphon-only" -> (parsedMeta?.serviceName?.ifBlank { "AUTO" } ?: "AUTO").uppercase()
                                pLow in listOf("stormdns", "cottendns", "whitedns", "soar", "masterdns", "masterdnsvpn", "mdns", "dnstt", "dnst", "noizdns", "vaydns", "slipstream") ->
                                    (parsedMeta?.serviceName?.ifBlank { "TXT" } ?: "TXT").uppercase()
                                parsedMeta?.fingerPrint?.isNotBlank() == true && !parsedMeta.fingerPrint.equals("none", ignoreCase = true) && (parsedMeta.security.equals("tls", true) || parsedMeta.security.equals("reality", true)) ->
                                    "uTLS"
                                else -> ""
                            }
                            if (candidate.equals(protocolBadge, true) || candidate.equals(coreBadge, true) || candidate.equals(securityBadge, true)) "" else candidate
                        }
                        val displayFlag = remember(server.countryFlag, server.address, server.name, server.rawConfig) {
                            GeoIpHelper.ensureValidFlag(server.countryFlag, server.address, server.name, server.rawConfig)
                        }
                        LaunchedEffect(server.id, server.address, server.port, server.rawConfig) {
                            val needsRefresh = GeoIpHelper.needsOnlineDomainRefresh(server.address) || GeoIpHelper.needsServerFlagRefresh(server.id, server.address, server.port, displayFlag)
                            if (needsRefresh || displayFlag == GeoIpHelper.GLOBE_EMOJI) {
                                val resolved = GeoIpHelper.resolveCountryFlag(
                                    host = server.address,
                                    remarks = server.name,
                                    rawConfig = server.rawConfig,
                                    port = server.port,
                                    forceOnline = needsRefresh
                                )
                                if (resolved != GeoIpHelper.GLOBE_EMOJI) {
                                    GeoIpHelper.markServerResolvedEndpoint(server.id, server.address, server.port)
                                }
                                if (resolved != server.countryFlag && resolved != GeoIpHelper.GLOBE_EMOJI) {
                                    val idx = servers.indexOfFirst { it.id == server.id }
                                    if (idx != -1) {
                                        servers[idx] = servers[idx].copy(countryFlag = resolved)
                                        LocalSettings.saveServers(context, servers)
                                    }
                                }
                            }
                        }
                        val isPingingNow = (pingingMap[server.id] == true)
                        val pVal = server.pingMs
                        val pBadgeColor = when {
                            isPingingNow -> Color(0xFF14B8A6)
                            pVal <= 0 -> Color(0xFF841617)
                            pVal <= 200 -> if (AppTheme.isLight) Color(0xFF059669) else Color(0xFF34D399)
                            else -> Color(0xFFFF9800)
                        }
                        val pBadgeText = when {
                            isPingingNow -> "..."
                            pVal > 0 -> "${pVal}ms"
                            pVal == -1 -> if (isFa) "\u062a\u0627\u06cc\u0645\u200c\u0627\u0648\u062a" else "timeout"
                            else -> if (isFa) "\u067e\u06cc\u0646\u06af" else "ping"
                        }

                        // Compute drift-free visual translation directly from finger position & current layout slot
                        val dragTxTy = if (isBeingDragged) {
                            val dispIdx = displayedServers.indexOfFirst { it.id == server.id }
                            val vis = serverListState.layoutInfo.visibleItemsInfo
                            if (dispIdx >= 0 && vis.isNotEmpty()) {
                                val rowIdx = if (compactMode) dispIdx / 2 else dispIdx
                                val rowInfo = vis.firstOrNull { it.index == rowIdx }
                                if (rowInfo != null) {
                                    val halfW = (listWidthPx / 2f).coerceAtLeast(1f)
                                    val col = if (compactMode) dispIdx % 2 else 0
                                    val baseLeft = if (compactMode) {
                                        if (isRtlGrid) (if (col == 0) halfW else 0f) else (if (col == 1) halfW else 0f)
                                    } else 0f
                                    val baseTop = rowInfo.offset.toFloat()
                                    val tx = if (compactMode) (dragFingerX - dragGrabOffsetX - baseLeft) else 0f
                                    val ty = (dragFingerY - dragGrabOffsetY - baseTop)
                                    tx to ty
                                } else (0f to 0f)
                            } else (0f to 0f)
                        } else (0f to 0f)

                        val isKeepT = AppTheme.isKeepTheme
                        val cardShape = RoundedCornerShape(if (isKeepT) 14.dp else 11.dp)
                        val isDarkCard = !AppTheme.isLight
                        val cardBorderStroke = when {
                            isBeingDragged -> androidx.compose.foundation.BorderStroke(1.5.dp, if (isKeepT) KeepThemePalette.SacredGold else Color(0xFF2DD4BF))
                            isKeepT && isSelected -> androidx.compose.foundation.BorderStroke(
                                1.35.dp,
                                Brush.horizontalGradient(
                                    listOf(
                                        if (isConnected) Color(0xFF34D399) else KeepThemePalette.SacredGold,
                                        KeepThemePalette.AuroraCyan,
                                        KeepThemePalette.RoyalAmethyst
                                    )
                                )
                            )
                            isKeepT && isPinned -> androidx.compose.foundation.BorderStroke(1.dp, KeepThemePalette.SacredGold.copy(alpha = 0.55f))
                            isKeepT -> androidx.compose.foundation.BorderStroke(
                                0.9.dp,
                                Brush.verticalGradient(
                                    listOf(Color.White.copy(alpha = 0.20f), KeepThemePalette.BorderAmethyst, Color(0x66000000))
                                )
                            )
                            isDarkCard && isSelected -> androidx.compose.foundation.BorderStroke(
                                1.15.dp,
                                Brush.horizontalGradient(
                                    listOf(
                                        if (isConnected) Color(0xFF4ADE80) else Color(0xFF2DD4BF),
                                        Color(0xFF0F766E),
                                        Color(0xFF1B3C54)
                                    )
                                )
                            )
                            !isDarkCard && isSelected -> androidx.compose.foundation.BorderStroke(1.1.dp, Color(0xFF025352))
                            isDarkCard && isPinned -> androidx.compose.foundation.BorderStroke(0.9.dp, Color(0x880F766E))
                            isDarkCard -> androidx.compose.foundation.BorderStroke(0.8.dp, AppTheme.ConfigCardBorder)
                            else -> androidx.compose.foundation.BorderStroke(0.75.dp, AppTheme.ConfigCardBorder)
                        }
                        val cardBgBrush = if (isDarkCard) {
                            Brush.verticalGradient(
                                colors = if (isSelected) listOf(AppTheme.SelectedCardTop, AppTheme.SelectedCardBottom)
                                else listOf(AppTheme.SurfaceCardTop, AppTheme.SurfaceCardBottom)
                            )
                        } else {
                            Brush.verticalGradient(listOf(AppTheme.ConfigCardBg, AppTheme.ConfigCardBg))
                        }

                        val selectBlinkAlpha = if (isSelected && !isMarkMode && KpcToast.isAppVisible) {
                            val inf = rememberInfiniteTransition(label = "SelectBarBlink")
                            val a by inf.animateFloat(
                                initialValue = 0.22f,
                                targetValue = 1.0f,
                                animationSpec = infiniteRepeatable(
                                    animation = tween(durationMillis = 520, easing = FastOutSlowInEasing),
                                    repeatMode = RepeatMode.Reverse
                                ),
                                label = "selectBlinkAlpha"
                            )
                            a
                        } else 1f

                        val isServerIpv6 = !com.example.vpnclient.core.DnsTunnelLocalProxy.isDnsTunnelProtocol(server.protocol) && (server.address.contains(":") || GeoIpHelper.isHostIpv6(server.address))

                        Card(
                            modifier = modifier
                                .fillMaxWidth()
                                .height(if (compactMode) 78.dp else 58.dp)
                                .zIndex(if (isBeingDragged) 30f else 0f)
                                .graphicsLayer {
                                    if (isBeingDragged) {
                                        translationX = dragTxTy.first
                                        translationY = dragTxTy.second
                                        scaleX = 1.03f
                                        scaleY = 1.03f
                                        shadowElevation = 18f
                                        alpha = 0.96f
                                    }
                                }
                                .clip(cardShape)
                                .clickable {
                                    if (isMarkMode) {
                                        pushMarkState()
                                        if (isMarked) markedServerIds.remove(server.id) else markedServerIds.add(server.id)
                                        if (markedServerIds.isEmpty()) markHistoryStack.clear()
                                    } else {
                                        val wasSameServer = (selectedServerId == server.id)
                                        selectedServerId = server.id
                                        LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, server.id)
                                        com.example.vpnclient.core.KpcShortcutHelper.rememberServerType(context, server)
                                        CoreBridge.activeEngineLabel = CoreBridge.resolveTargetEngineLabel(server.rawConfig.ifBlank { "" })
                                        val tunnelLiveOrSwitching = isConnected || TunnelVpnService.isVpnActive || TunnelVpnService.isConnecting
                                        if (tunnelLiveOrSwitching && !wasSameServer) {
                                            isConnected = true
                                            TunnelVpnService.start(context, server.rawConfig, bypassDomestic)
                                            coroutineScope.launch {
                                                delay(1100)
                                                if (selectedServerId == server.id) {
                                                    pingSingleServer(server, displayFlag)
                                                }
                                            }
                                        } else {
                                            pingSingleServer(server, displayFlag)
                                        }
                                    }
                                },
                            colors = CardDefaults.cardColors(containerColor = if (isDarkCard) Color.Transparent else AppTheme.ConfigCardBg),
                            shape = cardShape,
                            border = cardBorderStroke
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .background(cardBgBrush)
                                    .then(
                                        if (isDarkCard) Modifier.drawBehind {
                                            val hiAlpha = if (isSelected) 0.34f else 0.10f
                                            drawLine(
                                                brush = Brush.horizontalGradient(
                                                    listOf(
                                                        Color.Transparent,
                                                        Color(0xFF2DD4BF).copy(alpha = hiAlpha),
                                                        Color(0xFFFFFFFF).copy(alpha = hiAlpha * 0.5f),
                                                        Color.Transparent
                                                    )
                                                ),
                                                start = Offset(10.dp.toPx(), 0.7.dp.toPx()),
                                                end = Offset(size.width - 10.dp.toPx(), 0.7.dp.toPx()),
                                                strokeWidth = 0.9.dp.toPx()
                                            )
                                        } else Modifier
                                    )
                                    .padding(horizontal = if (compactMode) 8.dp else 10.dp, vertical = if (compactMode) 6.dp else 5.5.dp),
                                verticalArrangement = Arrangement.SpaceBetween
                            ) {
                                if (compactMode) {
                                    // === CLEAN 3-ROW TWO-COLUMN CARD LAYOUT ===
                                    // Row 1: Indicator + Flag + Full Readable Name + Aligned Ping Pill
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                                    ) {
                                        if (isMarkMode) {
                                            Box(
                                                contentAlignment = Alignment.Center,
                                                modifier = Modifier.size(14.dp).clip(RoundedCornerShape(3.5.dp))
                                                    .background(if (isMarked) Color(0xFF024F4D) else Color.Transparent)
                                                    .border(1.dp, if (isMarked) Color(0xFF2DD4BF) else AppTheme.GrayMuted, RoundedCornerShape(3.5.dp))
                                            ) {
                                                if (isMarked) Icon(Icons.Default.Check, contentDescription = null, tint = Color.White, modifier = Modifier.size(10.dp))
                                            }
                                        } else {
                                            Box(
                                                modifier = Modifier
                                                    .width(3.dp)
                                                    .height(14.dp)
                                                    .clip(RoundedCornerShape(2.dp))
                                                    .background(
                                                        when {
                                                            isSelected -> (if (AppTheme.isLight) Color(0xFF025352) else Color(0xFF4ADE80)).copy(alpha = selectBlinkAlpha)
                                                            isPinned -> Color(0xFF2DD4BF)
                                                            else -> if (AppTheme.isLight) Color(0xFFB2BEB5) else Color(0xFF1E364D)
                                                        }
                                                    )
                                            )
                                        }
                                        if (isPinned) {
                                            Icon(Icons.Default.PushPin, contentDescription = null, tint = Color(0xFF34D399), modifier = Modifier.size(10.5.dp).rotate(35f))
                                        }
                                        Text(text = displayFlag, fontSize = 12.sp)
                                        Text(
                                            text = server.name.ifBlank { server.address },
                                            color = AppTheme.GrayLight,
                                            fontWeight = FontWeight.Bold,
                                            fontSize = 11.sp,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f)
                                        )
                                        Surface(
                                            color = pBadgeColor.copy(alpha = 0.14f),
                                            shape = RoundedCornerShape(4.5.dp),
                                            border = androidx.compose.foundation.BorderStroke(0.65.dp, pBadgeColor.copy(alpha = 0.45f)),
                                            modifier = Modifier.clickable { pingSingleServer(server) }
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(horizontal = 4.5.dp, vertical = 1.5.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(2.5.dp)
                                            ) {
                                                Box(modifier = Modifier.size(3.8.dp).clip(CircleShape).background(pBadgeColor))
                                                Text(
                                                    text = pBadgeText,
                                                    color = pBadgeColor,
                                                    fontSize = 7.8.sp,
                                                    fontWeight = FontWeight.ExtraBold,
                                                    fontFamily = FontFamily.Monospace,
                                                    maxLines = 1
                                                )
                                            }
                                        }
                                    }

                                    // Row 2: Clean Compact Info Badges (Protocol + Security/IPv6, never overflows)
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                                    ) {
                                        Surface(
                                            color = if (AppTheme.isLight) Color(0xFFEAF2F1) else Color(0xFF0E2233),
                                            shape = RoundedCornerShape(4.dp),
                                            border = androidx.compose.foundation.BorderStroke(0.65.dp, if (AppTheme.isLight) Color(0xFFB2BEB5) else Color(0xFF1F425E))
                                        ) {
                                            Text(
                                                text = protocolBadge,
                                                color = if (AppTheme.isLight) Color(0xFF025352) else Color(0xFF2DD4BF),
                                                fontSize = 7.8.sp,
                                                fontWeight = FontWeight.ExtraBold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                                modifier = Modifier.padding(horizontal = 4.5.dp, vertical = 1.dp)
                                            )
                                        }
                                        val secondTag = securityBadge.ifBlank { extraBadge }
                                        if (secondTag.isNotEmpty()) {
                                            Surface(
                                                color = if (AppTheme.isLight) Color(0xFFE8F4F2) else Color(0xFF0B2527),
                                                shape = RoundedCornerShape(4.dp),
                                                border = androidx.compose.foundation.BorderStroke(0.65.dp, if (AppTheme.isLight) Color(0xFF9BBFB9) else Color(0xFF1C4F4A))
                                            ) {
                                                Text(
                                                    text = secondTag,
                                                    color = if (AppTheme.isLight) Color(0xFF0F766E) else Color(0xFF5EEAD4),
                                                    fontSize = 7.6.sp,
                                                    fontWeight = FontWeight.SemiBold,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    modifier = Modifier.padding(horizontal = 4.5.dp, vertical = 1.dp)
                                                )
                                            }
                                        }
                                        if (isServerIpv6) {
                                            Surface(
                                                color = if (AppTheme.isLight) Color(0xFFE0F2FE) else Color(0xFF0C2236),
                                                shape = RoundedCornerShape(4.dp),
                                                border = androidx.compose.foundation.BorderStroke(0.65.dp, if (AppTheme.isLight) Color(0xFF7DD3FC) else Color(0xFF0369A1))
                                            ) {
                                                Text(
                                                    text = "IPv6",
                                                    color = if (AppTheme.isLight) Color(0xFF0369A1) else Color(0xFF38BDF8),
                                                    fontSize = 7.2.sp,
                                                    fontWeight = FontWeight.ExtraBold,
                                                    fontFamily = FontFamily.Monospace,
                                                    maxLines = 1,
                                                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp)
                                                )
                                            }
                                        }
                                    }

                                    // Row 3: Aligned Footer Bar (Core Engine Label + Uniform Action Buttons)
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(
                                            text = coreBadge,
                                            color = AppTheme.GrayMuted,
                                            fontSize = 7.8.sp,
                                            fontWeight = FontWeight.Bold,
                                            fontFamily = FontFamily.Monospace,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f)
                                        )
                                        val bSize = 21.dp
                                        val iSize = 12.dp
                                        if (isMarkMode) {
                                            Box(
                                                contentAlignment = Alignment.Center,
                                                modifier = Modifier.size(bSize).clip(RoundedCornerShape(5.dp))
                                                    .background(if (isPinned) Color(0x3310B981) else AppTheme.ActionBtnBg)
                                                    .border(0.7.dp, if (isPinned) Color(0xFF34D399) else AppTheme.ActionBtnBorder, RoundedCornerShape(5.dp))
                                                    .clickable { togglePinForServer(server.id) }
                                            ) {
                                                Icon(Icons.Default.PushPin, contentDescription = null, tint = if (isPinned) Color(0xFF34D399) else Color(0xFF2DD4BF), modifier = Modifier.size(iSize).rotate(if (isPinned) 0f else 35f))
                                            }
                                        } else {
                                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                                if (server.isVipLocked) {
                                                    if (com.example.vpnclient.core.DnsTunnelLocalProxy.isDnsTunnelProtocol(server.protocol)) {
                                                        Surface(
                                                            color = if (AppTheme.isLight) Color(0xFFEAF2F1) else Color(0xFF024F4D),
                                                            shape = RoundedCornerShape(4.5.dp),
                                                            border = androidx.compose.foundation.BorderStroke(0.7.dp, AppTheme.AccentTeal),
                                                            modifier = Modifier.clickable { lockedDnsServerToConfigure = server }
                                                        ) {
                                                            Text("DNS", color = if (AppTheme.isLight) Color(0xFF025352) else Color(0xFF99F6E4), fontSize = 7.8.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 5.dp, vertical = 2.dp))
                                                        }
                                                    }
                                                    Surface(
                                                        color = if (AppTheme.isLight) Color(0xFFEAF2F1) else Color(0xFF0A2426),
                                                        shape = RoundedCornerShape(4.5.dp),
                                                        border = androidx.compose.foundation.BorderStroke(0.7.dp, AppTheme.AccentTeal)
                                                    ) {
                                                        Text("\uD83D\uDD12", fontSize = 8.5.sp, modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.5.dp))
                                                    }
                                                } else {
                                                    Box(contentAlignment = Alignment.Center, modifier = Modifier.size(bSize).clip(RoundedCornerShape(5.dp)).background(AppTheme.ActionBtnBg).border(0.7.dp, AppTheme.ActionBtnBorder, RoundedCornerShape(5.dp)).clickable { isCreatingNewServer = false; serverToEdit = server }) {
                                                        Icon(Icons.Default.Edit, contentDescription = null, tint = AppTheme.ActionBtnIcon, modifier = Modifier.size(iSize))
                                                    }
                                                    Box(contentAlignment = Alignment.Center, modifier = Modifier.size(bSize).clip(RoundedCornerShape(5.dp)).background(AppTheme.ActionBtnBg).border(0.7.dp, AppTheme.ActionBtnBorder, RoundedCornerShape(5.dp)).clickable { serverForQrShare = server }) {
                                                        Icon(Icons.Default.Share, contentDescription = null, tint = AppTheme.ActionBtnIcon, modifier = Modifier.size(iSize))
                                                    }
                                                }
                                                Box(contentAlignment = Alignment.Center, modifier = Modifier.size(bSize).clip(RoundedCornerShape(5.dp)).background(AppTheme.ActionBtnBg).border(0.7.dp, AppTheme.ActionBtnBorder, RoundedCornerShape(5.dp)).clickable {
                                                    markedServerIds.remove(server.id); pinnedServerIds.remove(server.id); savePinnedIds(); servers.remove(server)
                                                    if (selectedServerId == server.id) {
                                                        selectedServerId = servers.firstOrNull()?.id ?: ""
                                                        LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, selectedServerId)
                                                    }
                                                    LocalSettings.saveServers(context, servers)
                                                }) {
                                                    Icon(Icons.Default.DeleteOutline, contentDescription = null, tint = AppTheme.ActionBtnIcon, modifier = Modifier.size(iSize))
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    // === STANDARD 1-COLUMN CARD LAYOUT ===
                                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                        if (isMarkMode) {
                                            Box(
                                                contentAlignment = Alignment.Center,
                                                modifier = Modifier.size(15.dp).clip(RoundedCornerShape(4.dp))
                                                    .background(if (isMarked) Color(0xFF024F4D) else Color.Transparent)
                                                    .border(1.dp, if (isMarked) Color(0xFF024F4D) else AppTheme.GrayMuted, RoundedCornerShape(4.dp))
                                            ) {
                                                if (isMarked) Icon(Icons.Default.Check, contentDescription = null, tint = Color.White, modifier = Modifier.size(11.dp))
                                            }
                                        } else {
                                            Box(
                                                modifier = Modifier
                                                    .width(3.5.dp)
                                                    .height(15.dp)
                                                    .clip(RoundedCornerShape(2.dp))
                                                    .background(
                                                        when {
                                                            isSelected -> (if (AppTheme.isLight) Color(0xFF025352) else Color(0xFF4ADE80)).copy(alpha = selectBlinkAlpha)
                                                            isPinned -> Color(0xFF2DD4BF)
                                                            else -> if (AppTheme.isLight) Color(0xFFB2BEB5) else Color(0xFF1E2D4A)
                                                        }
                                                    )
                                            )
                                        }
                                        if (isPinned) {
                                            Spacer(modifier = Modifier.width(4.dp))
                                            Icon(Icons.Default.PushPin, contentDescription = null, tint = Color(0xFF34D399), modifier = Modifier.size(12.5.dp).rotate(35f))
                                        }
                                        Spacer(modifier = Modifier.width(5.dp))
                                        Text(text = displayFlag, fontSize = 13.sp)
                                        Spacer(modifier = Modifier.width(5.dp))
                                        Text(
                                            text = server.name.ifBlank { server.address },
                                            color = AppTheme.GrayLight, fontWeight = FontWeight.Bold,
                                            fontSize = 12.5.sp,
                                            maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f)
                                        )
                                        Spacer(modifier = Modifier.width(4.dp))
                                        val bSize = 23.dp
                                        val iSize = 13.5.dp
                                        if (isMarkMode) {
                                            Box(contentAlignment = Alignment.Center, modifier = Modifier.size(bSize).clip(RoundedCornerShape(5.dp)).background(if (isPinned) Color(0x3310B981) else Color(0xFF141B2D)).border(0.6.dp, if (isPinned) Color(0xFF34D399) else Color(0x5538BDF8), RoundedCornerShape(5.dp)).clickable { togglePinForServer(server.id) }) {
                                                Icon(Icons.Default.PushPin, contentDescription = null, tint = if (isPinned) Color(0xFF34D399) else Color(0xFF2DD4BF), modifier = Modifier.size(iSize).rotate(if (isPinned) 0f else 35f))
                                            }
                                        } else {
                                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                                if (server.isVipLocked) {
                                                    if (com.example.vpnclient.core.DnsTunnelLocalProxy.isDnsTunnelProtocol(server.protocol)) {
                                                        Surface(
                                                            color = if (AppTheme.isLight) Color(0xFFEAF2F1) else Color(0xFF024F4D),
                                                            shape = RoundedCornerShape(5.dp),
                                                            border = androidx.compose.foundation.BorderStroke(0.7.dp, AppTheme.AccentTeal),
                                                            modifier = Modifier.clickable { lockedDnsServerToConfigure = server }
                                                        ) {
                                                            Text(text = "DNS", color = if (AppTheme.isLight) Color(0xFF025352) else Color(0xFF99F6E4), fontSize = 8.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.5.dp))
                                                        }
                                                    }
                                                    Surface(color = if (AppTheme.isLight) Color(0xFFEAF2F1) else Color(0xFF0A2426), shape = RoundedCornerShape(5.dp), border = androidx.compose.foundation.BorderStroke(0.7.dp, AppTheme.AccentTeal)) {
                                                        Text("\uD83D\uDD12", fontSize = 9.5.sp, modifier = Modifier.padding(horizontal = 5.dp, vertical = 2.dp))
                                                    }
                                                } else {
                                                    Box(contentAlignment = Alignment.Center, modifier = Modifier.size(bSize).clip(RoundedCornerShape(5.dp)).background(AppTheme.ActionBtnBg).border(0.7.dp, AppTheme.ActionBtnBorder, RoundedCornerShape(5.dp)).clickable { isCreatingNewServer = false; serverToEdit = server }) {
                                                        Icon(Icons.Default.Edit, contentDescription = null, tint = AppTheme.ActionBtnIcon, modifier = Modifier.size(iSize))
                                                    }
                                                    Box(contentAlignment = Alignment.Center, modifier = Modifier.size(bSize).clip(RoundedCornerShape(5.dp)).background(AppTheme.ActionBtnBg).border(0.7.dp, AppTheme.ActionBtnBorder, RoundedCornerShape(5.dp)).clickable { serverForQrShare = server }) {
                                                        Icon(Icons.Default.Share, contentDescription = null, tint = AppTheme.ActionBtnIcon, modifier = Modifier.size(iSize))
                                                    }
                                                }
                                                Box(contentAlignment = Alignment.Center, modifier = Modifier.size(bSize).clip(RoundedCornerShape(5.dp)).background(AppTheme.ActionBtnBg).border(0.7.dp, AppTheme.ActionBtnBorder, RoundedCornerShape(5.dp)).clickable {
                                                    markedServerIds.remove(server.id); pinnedServerIds.remove(server.id); savePinnedIds(); servers.remove(server)
                                                    if (selectedServerId == server.id) {
                                                        selectedServerId = servers.firstOrNull()?.id ?: ""
                                                        LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, selectedServerId)
                                                    }
                                                    LocalSettings.saveServers(context, servers)
                                                }) {
                                                    Icon(Icons.Default.DeleteOutline, contentDescription = null, tint = AppTheme.ActionBtnIcon, modifier = Modifier.size(iSize))
                                                }
                                            }
                                        }
                                    }

                                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.weight(1f)) {
                                            Surface(color = if (AppTheme.isLight) Color(0xFFEAF2F1) else Color(0xFF141824), shape = RoundedCornerShape(4.dp), border = androidx.compose.foundation.BorderStroke(0.7.dp, if (AppTheme.isLight) Color(0xFFB2BEB5) else Color(0xFF3B4258))) {
                                                Text(text = protocolBadge, color = if (AppTheme.isLight) Color(0xFF025352) else Color(0xFF14B8A6), fontSize = 8.sp, fontWeight = FontWeight.Bold, maxLines = 1, modifier = Modifier.padding(horizontal = 4.5.dp, vertical = 1.dp))
                                            }
                                            if (!coreBadge.equals(protocolBadge, ignoreCase = true)) {
                                                Surface(color = if (AppTheme.isLight) Color(0xFFF5F5F5) else Color(0xFF0E1B2A), shape = RoundedCornerShape(4.dp), border = androidx.compose.foundation.BorderStroke(0.7.dp, if (AppTheme.isLight) Color(0xFFB2BEB5) else Color(0xFF1E3A5F))) {
                                                    Text(text = coreBadge, color = if (AppTheme.isLight) Color(0xFF696969) else Color(0xFF93C5FD), fontSize = 7.5.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, maxLines = 1, modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp))
                                                }
                                            }
                                            if (securityBadge.isNotEmpty()) {
                                                Surface(color = if (AppTheme.isLight) Color(0xFFE8F4F2) else Color(0xFF122220), shape = RoundedCornerShape(4.dp), border = androidx.compose.foundation.BorderStroke(0.7.dp, if (AppTheme.isLight) Color(0xFF9BBFB9) else Color(0xFF234E48))) {
                                                    Text(text = securityBadge, color = if (AppTheme.isLight) Color(0xFF0F766E) else Color(0xFF2DD4BF), fontSize = 8.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, modifier = Modifier.padding(horizontal = 4.5.dp, vertical = 1.dp))
                                                }
                                            }
                                            if (isServerIpv6) {
                                                val v6CcCode = GeoIpHelper.emojiToCountryCode(displayFlag).orEmpty()
                                                val v6BadgeLabel = if (v6CcCode.length == 2) "IPv6 ($v6CcCode)" else "IPv6"
                                                Surface(color = if (AppTheme.isLight) Color(0xFFE0F2FE) else Color(0xFF0C2236), shape = RoundedCornerShape(4.dp), border = androidx.compose.foundation.BorderStroke(0.7.dp, if (AppTheme.isLight) Color(0xFF7DD3FC) else Color(0xFF0369A1))) {
                                                    Text(text = v6BadgeLabel, color = if (AppTheme.isLight) Color(0xFF0369A1) else Color(0xFF38BDF8), fontSize = 7.5.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, maxLines = 1, modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp))
                                                }
                                            }
                                            if (extraBadge.isNotEmpty()) {
                                                Surface(color = if (AppTheme.isLight) Color(0xFFF5F5F5) else Color(0xFF121A24), shape = RoundedCornerShape(4.dp), border = androidx.compose.foundation.BorderStroke(0.7.dp, if (AppTheme.isLight) Color(0xFFB2BEB5) else Color(0xFF283B4E))) {
                                                    Text(text = extraBadge, color = if (AppTheme.isLight) Color(0xFF696969) else Color(0xFF2DD4BF), fontSize = 8.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, modifier = Modifier.padding(horizontal = 4.5.dp, vertical = 1.dp))
                                                }
                                            }
                                        }
                                        Surface(
                                            color = pBadgeColor.copy(alpha = 0.12f), shape = RoundedCornerShape(4.dp),
                                            border = androidx.compose.foundation.BorderStroke(0.6.dp, pBadgeColor.copy(alpha = 0.38f)),
                                            modifier = Modifier.clickable { pingSingleServer(server) }
                                        ) {
                                            Row(modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                                                Box(modifier = Modifier.size(4.dp).clip(CircleShape).background(pBadgeColor))
                                                Text(text = pBadgeText, color = pBadgeColor, fontSize = 8.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace, maxLines = 1)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 10.dp)) {
                        val activeQuery = serverSearchQuery.trim().lowercase()
                        if (showUniversalSearchDialog && activeQuery.isNotEmpty()) {
                            fun reconnectFromQuickSearch() {
                                ConfigGenerator.syncRoutingPrefs(context)
                                CoreBridge.customMtuSize = ConfigGenerator.customMtu
                                showSavedPill()
                                if (isConnected) {
                                    val activeSrv = servers.find { it.id == selectedServerId } ?: servers.firstOrNull()
                                    if (activeSrv != null) TunnelVpnService.start(context, activeSrv.rawConfig, bypassDomestic)
                                }
                            }
              data class QuickSettingItem(
                val title: String,
                val sub: String,
                val keywords: String,
                val badge: String = "SET",
                val isSwitch: Boolean = false,
                val checked: Boolean = false,
                val onToggleOrClick: () -> Unit
              )
              fun openNewProtocolQuick(protoKey: String, protoLabel: String, defaultPort: Int = 443) {
                isCreatingNewServer = true
                serverToEdit = ServerNode(
                  id = "new_" + System.currentTimeMillis(),
                  name = "$protoLabel Server",
                  address = "",
                  port = defaultPort,
                  protocol = protoKey.uppercase(),
                  rawConfig = ""
                )
                showUniversalSearchDialog = false
                serverSearchQuery = ""
              }
              val allQuickSettings = listOf(
                // === TOOLS ===
                QuickSettingItem(
                  if (isFa) "\u062c\u0639\u0644 \u0645\u0648\u0642\u0639\u06cc\u062a (GPS / GNSS Spoofing)" else "GPS / GNSS Spoofing",
                  if (isFa) "\u062a\u063a\u06cc\u06cc\u0631 \u0648\u0627\u0642\u0639\u06cc GPS + \u0647\u0645\u06af\u0627\u0645\u200c\u0633\u0627\u0632\u06cc \u0628\u0627 \u0633\u0631\u0648\u0631 VPN" else "Real system GPS/GNSS spoofing + VPN Auto-Sync",
                  "gps gnss spoof mock location fake",
                  badge = "NET"
                ) {
                  showGpsSpoofDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "Firefox VPN (\u0633\u0631\u0648\u06cc\u0633 \u0631\u0627\u06cc\u06af\u0627\u0646 \u0645\u0648\u0632\u06cc\u0644\u0627)" else "Firefox VPN (Mozilla IP Protection)",
                  if (isFa) "\u062a\u0627\u0646\u0644 Fastly HTTP/2 \u0628\u0627 \u062d\u0633\u0627\u0628 \u0631\u0627\u06cc\u06af\u0627\u0646 \u0641\u0627\u06cc\u0631\u0641\u0627\u06a9\u0633" else "Free Fastly HTTP/2 CONNECT tunnel with Mozilla account",
                  "firefox mozilla vpn fastly masque ip protection fpn \u0641\u0627\u06cc\u0631\u0641\u0627\u06a9\u0633 \u0645\u0648\u0632\u06cc\u0644\u0627",
                  badge = "TOOL"
                ) {
                  showFirefoxVpnDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "Opera VPN / Riseup VPN / SSH" else "Opera VPN / Riseup VPN / SSH Tunnel",
                  if (isFa) "سرویس رایگان اپرا و رایزآپ بدون اکانت + تونل مستقیم SSH" else "Free no-account Opera & Riseup VPN + Dynamic SSH SOCKS5",
                  "opera riseup leap ssh tunnel free vpn اپرا رایزآپ",
                  badge = "TOOL"
                ) {
                  extraServicesInitialTab = 0; showExtraServicesHubDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "\u06cc\u0627\u0628\u0646\u062f\u0647 \u06a9\u0627\u0646\u0641\u06cc\u06af \u0622\u0632\u0627\u062f (Free Config Core)" else "Free Config Finder Core",
                  if (isFa) "\u062c\u0633\u062a\u062c\u0648\u06cc \u0627\u06cc\u0646\u062a\u0631\u0646\u062a \u0622\u0632\u0627\u062f\u060c \u062a\u0633\u062a \u0627\u062a\u0635\u0627\u0644 \u0648 \u0627\u0646\u062a\u062e\u0627\u0628 \u06a9\u0634\u0648\u0631" else "Crawl public internet, test live connectivity & pick country",
                  "freecore free core config finder search vless vmess hy2 openvpn slipnet stormdns soar amnezia",
                  badge = "TOOL"
                ) {
                  showFreeConfigFinderDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "\u0627\u0634\u062a\u0631\u0627\u06a9 \u0631\u0648\u06cc WiFi (Hotspot)" else "Share on WiFi (Hotspot Proxy)",
                  if (isFa) "\u0627\u0634\u062a\u0631\u0627\u06a9 \u062a\u0627\u0646\u0644 \u0628\u0627 \u0645\u062d\u062f\u0648\u062f\u06cc\u062a \u06a9\u0627\u0631\u0628\u0631\u060c \u0633\u0631\u0639\u062a \u0648 \u0631\u0645\u0632" else "Share tunneled internet via WiFi with user limits & auth",
                  "share on wifi hotspot tethering lan proxy user limit",
                  badge = "NET"
                ) {
                  showWifiShareDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "\u0633\u0627\u062e\u062a / \u0627\u06cc\u0645\u067e\u0648\u0631\u062a OpenVPN (.ovpn)" else "OpenVPN (.ovpn)",
                  if (isFa) "\u0627\u062a\u0635\u0627\u0644 \u06a9\u0627\u0645\u0644 OpenVPN 2.x (UDP/TCP, TLS-Crypt, AES-GCM)" else "Full OpenVPN 2.x (UDP/TCP, TLS-Crypt, AES-GCM)",
                  "openvpn ovpn udp tcp tls-crypt tls-auth",
                  badge = "PROTO"
                ) {
                  openNewProtocolQuick("openvpn", "OpenVPN", 1194)
                },
                QuickSettingItem(
                  if (isFa) "\u062a\u0631\u0645\u06cc\u0646\u0627\u0644 (Shell & SSH)" else "Terminal (Shell & SSH)",
                  if (isFa) "محیط شل ایزوله مشابه Termux / PowerShell و SSH" else "Isolated Termux / PowerShell shell & SSH client",
                  "terminal termux ssh shell powershell cmd bash console ترمینال شل پاورشل",
                  badge = "TOOL"
                ) {
                  showTerminalDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "\u0627\u0633\u06a9\u0646\u0631 \u062a\u062e\u0635\u0635\u06cc SNI \u0648 Reality" else "SNI & Reality Pro Scanner",
                  if (isFa) "\u062a\u0633\u062a TLS 1.3 + H2 + ECH + DPI Reset \u0648 \u0627\u0639\u0645\u0627\u0644 SNI" else "Scan 53+ domains for TLS 1.3 + H2 + ECH & apply SNI",
                  "sni reality scanner dest bughost tls13 h2 ech \u0627\u0633\u06a9\u0646\u0631 \u0631\u06cc\u0627\u0644\u06cc\u062a\u06cc",
                  badge = "TOOL"
                ) {
                  showSniScannerDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "آزمایشگاه اسکنر (۶ ابزار)" else "Pro Scanner Lab (6 Tools)",
                  if (isFa) "اسکنر آی‌پی تمیز، DNS، WARP، پورت/TLS/ECH، نشت و تست سرعت" else "Clean IP, Deep DNS, WARP, Ports/TLS/ECH, Leak & Speed Test",
                  "scanner pro scanner lab clean ip cloudflare fastly akamai deep dns warp port tls ech leak speed test اسکنر آی پی تمیز تست سرعت نشت",
                  badge = "TOOL"
                ) {
                  showScannerSuiteDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "راه‌انداز خودکار VPS (SSH)" else "VPS Auto-Deployer (SSH)",
                  if (isFa) "نصب یک‌کلیکی Reality، XHTTP، Hysteria2، MasterDNS و AWG" else "1-Click SSH deploy for Reality, XHTTP, HY2, MasterDNS & AWG",
                  "vps deploy deployer auto server install ssh reality xhttp hysteria masterdns amneziawg نصب سرور شخصی",
                  badge = "TOOL"
                ) {
                  showVpsDeployDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "آپدیت GeoIP، ترافیک و پاکسازی کش" else "GeoData, Traffic & Cache Cleaner",
                  if (isFa) "بروزرسانی geoip/geosite، مصرف هر سرور و پاکسازی کش" else "Update geoip/geosite, per-server traffic & clear caches",
                  "geodata geoip geosite traffic stats clean cache cleaner پاکسازی کش ترافیک",
                  badge = "TOOL"
                ) {
                  showGeoTrafficDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "گزارش سیستم (KeepLog)" else "KeepLog Console",
                  if (isFa) "مشاهده زنده لاگ‌های هسته و تست عمیق" else "Open live diagnostic terminal & logs",
                  "log keeplog kpc diagnostic console لاگ تست گزارش",
                  badge = "TOOL"
                ) {
                  AppLogger.init(context); AppLogger.showLogDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "سوییچ خودکار (Auto-Failover)" else "Auto-Failover",
                  if (isFa) "تعویض خودکار سرور در صورت قطع شدن تانل" else "Automatically switch to fastest backup server on drop",
                  "failover auto switch backup سوییچ خودکار",
                  badge = "SET", isSwitch = true, checked = autoFailoverEnabled
                ) {
                  val nv = !autoFailoverEnabled; autoFailoverEnabled = nv
                  LocalSettings.setBoolean(context, com.example.vpnclient.core.TunnelMonitorEngine.KEY_AUTO_FAILOVER, nv)
                  showSavedPill("Auto-Failover: ${if (nv) "ON" else "OFF"}")
                },
                // === PROTOCOLS (1-TAP CREATE / OPEN) ===
                QuickSettingItem(
                  if (isFa) "ساخت کانفیگ Aether (MASQUE / Tor / Psiphon)" else "Aether (MASQUE / WARP / Tor / Psiphon)",
                  if (isFa) "باز کردن ادیتور هوشمند Aether با اسکنر و کلید ضد فیلتر" else "Open Aether builder with MASQUE-H2, Tor, Psiphon & scanner",
                  "aether masque h2 h3 tor psiphon warp gool mim wiw اتر مسک تور سایفون",
                  badge = "PROTO"
                ) {
                  openNewProtocolQuick("aether", "Aether", 0)
                },
                QuickSettingItem(
                  if (isFa) "ساخت کانفیگ WARP" else "WARP (Cloudflare UDP)",
                  if (isFa) "دریافت کلید واقعی و اسکن Endpoint کلودفلر" else "Real WARP key registration & UDP endpoint scanner",
                  "warp cloudflare udp endpoint وارپ کلودفلر",
                  badge = "PROTO"
                ) {
                  openNewProtocolQuick("warp", "WARP", 2408)
                },
                QuickSettingItem(
                  if (isFa) "ساخت کانفیگ AmneziaWG (AWG)" else "AmneziaWG (AWG 2.0)",
                  if (isFa) "تانل ضد DPI همراه با نصب خودکار روی سرور شخصی" else "Anti-DPI WireGuard + 1-click personal VPS installer",
                  "amneziawg awg amnezia wireguard vpn امنزیا",
                  badge = "PROTO"
                ) {
                  openNewProtocolQuick("amneziawg", "AmneziaWG", 51820)
                },
                QuickSettingItem(
                  if (isFa) "ساخت کانفیگ StormDNS / MasterDNS" else "StormDNS / MasterDNS Tunnel",
                  if (isFa) "تانل DNS همراه با اسکنر عمیق ریسالور و تایید NS کلودفلر" else "DNS tunnel with Deep DNS Scanner & CF NS verifier",
                  "stormdns masterdns dns tunnel cottendns whitedns استورم مستر دی ان اس",
                  badge = "PROTO"
                ) {
                  openNewProtocolQuick("stormdns", "StormDNS", 53)
                },
                QuickSettingItem(
                  if (isFa) "ساخت کانفیگ DNSTT / VayDNS / Slipstream" else "DNSTT / VayDNS / Slipstream",
                  if (isFa) "پیکربندی تانل‌های DNS جایگزین" else "Configure DNSTT, VayDNS or Slipstream tunnel",
                  "dnstt slowdns vaydns slipstream dns tunnel",
                  badge = "PROTO"
                ) {
                  openNewProtocolQuick("dnstt", "DNSTT", 53)
                },
                QuickSettingItem(
                  if (isFa) "ساخت کانفیگ Serverless (بدون سرور ایران)" else "Serverless (Iran v59)",
                  if (isFa) "پروفایل‌های Frag-A / Frag-B / OOB + اسکنر آی‌پی تمیز" else "Frag-A, Frag-B, OOB presets + Clean IP scanner",
                  "serverless iran fragment oob بدون سرور ایران",
                  badge = "PROTO"
                ) {
                  openNewProtocolQuick("serverless", "Serverless", 443)
                },
                QuickSettingItem(
                  if (isFa) "ساخت کانفیگ MitM-DomainFronting" else "MitM-DomainFronting (v23)",
                  if (isFa) "مدیریت سرتیفیکیت شخصی CA و Domain Fronting" else "Personal CA certificate manager & CDN Domain Fronting",
                  "mitm domainfronting fronting ca cert دامنه فرانتینگ",
                  badge = "PROTO"
                ) {
                  openNewProtocolQuick("domainfronting", "MitM-DF", 443)
                },
                QuickSettingItem(
                  if (isFa) "ساخت کانفیگ VLESS / VMess / Trojan / HY2 / TUIC" else "Create Custom VLESS / HY2 / TUIC / WG",
                  if (isFa) "ساخت دستی کانفیگ با تنظیمات کامل TLS، Reality و xHTTP" else "Build custom VLESS, VMess, Trojan, Hysteria2, TUIC, SS or WG",
                  "vless vmess trojan hysteria2 hy2 tuic wireguard wg shadowsocks ss ssh3 reality xhttp grpc ws custom create ساخت کانفیگ",
                  badge = "PROTO"
                ) {
                  openNewProtocolQuick("vless", "Custom", 443)
                },
                // === VIP & QUICK ACTIONS ===
                QuickSettingItem(
                  if (isFa) "کانفیگ رایگان (KeepConfig)" else "KeepConfig Free Servers",
                  if (isFa) "دریافت یک‌کلیکی کانفیگ‌های قفل‌شده و آماده" else "1-tap instant encrypted KeepConfig servers",
                  "vip keepconfig free encrypted anonymous وی آی پی رایگان",
                  badge = "FREE"
                ) {
                  showKeepConfigSheet = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "اسکن بارکد (QR Code)" else "Scan QR Code",
                  if (isFa) "اسکن با دوربین یا انتخاب تصویر از گالری" else "Scan config QR via camera or gallery image",
                  "qr scan barcode camera gallery بارکد کیوآر اسکن",
                  badge = "ACT"
                ) {
                  showQrImportDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "افزودن از کلیپ‌بورد" else "Import from Clipboard",
                  if (isFa) "وارد کردن لینک یا JSON کپی‌شده" else "Paste and import config link or JSON from clipboard",
                  "clipboard import paste کلیپ بورد پیست افزودن",
                  badge = "ACT"
                ) {
                  val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                  val clip = cm.primaryClip
                  val clipText = if (clip != null && clip.itemCount > 0) clip.getItemAt(0).coerceToText(context)?.toString()?.trim().orEmpty() else ""
                  if (clipText.isNotEmpty()) importSingleConfig(clipText)
                  else KpcToast.makeText(context, strings["toast_clipboard_empty"] ?: "Clipboard is empty", Toast.LENGTH_SHORT).show()
                  showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "افزودن دستی JSON / لینک" else "Import Full JSON / URI",
                  if (isFa) "وارد کردن کانفیگ خام JSON یا URI" else "Paste raw JSON or config URI manually",
                  "json js manual import uri افزودن دستی لینک",
                  badge = "ACT"
                ) {
                  showManualInputDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "افزودن از فایل" else "Import from File",
                  if (isFa) "انتخاب فایل .json، .conf یا .txt" else "Load config from local .json, .conf or .txt file",
                  "file import conf txt json فایل",
                  badge = "ACT"
                ) {
                  filePicker.launch(arrayOf("*/*")); showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "تست پینگ همه سرورها" else "Ping All Servers",
                  if (isFa) "اندازه‌گیری پینگ واقعی تمام کانفیگ‌ها" else "Measure real latency for all saved servers",
                  "ping all test delay تست پینگ همه",
                  badge = "ACT"
                ) {
                  triggerPingAll(); showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(
                  if (isFa) "مرتب‌سازی بر اساس پینگ" else "Sort Servers by Ping",
                  if (isFa) "چیدمان از کمترین تا بیشترین پینگ" else "Order servers from lowest to highest latency",
                  "sort ping order مرتب سازی پینگ",
                  badge = "ACT"
                ) {
                  val sorted = servers.toList().sortedWith(compareBy<ServerNode> { if (it.pingMs > 0) 0 else 1 }.thenBy { if (it.pingMs > 0) it.pingMs else Int.MAX_VALUE })
                  servers.clear(); servers.addAll(sorted); LocalSettings.saveServers(context, servers)
                  showSavedPill(if (isFa) "مرتب‌سازی بر اساس پینگ" else "Sorted by Ping"); showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                // === SETTINGS & SWITCHES ===
                QuickSettingItem(
                  "${strings["core_engine_title"] ?: "Core Engine"} (${selectedCoreEngine.uppercase()})",
                  if (isFa) "تغییر بین حالت Auto / Xray / V2Fly / Sing-box / Aether" else "Tap to switch Auto / Xray / V2Fly / Sing-box / Aether",
                  "core engine xray v2fly v2ray singbox aether auto موتور هسته",
                  badge = "CORE"
                ) {
                  val nextE = when (selectedCoreEngine.lowercase()) { "auto" -> "xray"; "xray" -> "v2fly"; "v2fly" -> "singbox"; "singbox" -> "aether"; else -> "auto" }
                  selectedCoreEngine = nextE; LocalSettings.setString(context, "pref_core_engine_mode", nextE); CoreBridge.coreEngineMode = nextE; reconnectFromQuickSearch()
                },
                QuickSettingItem(
                  "${strings["theme_label"] ?: "Theme"} (${currentThemeMode.label})",
                  if (isFa) "تغییر پوسته بین روشن / تاریک / خودکار / اختصاصی" else "Cycle Light / Dark / Auto / Aurora",
                  "theme light dark auto keeptheme keep flower پوسته تم روشن تاریک",
                  badge = "UI"
                ) {
                  val nextTheme = when (currentThemeMode) {
                    ThemeMode.LIGHT -> ThemeMode.DARK
                    ThemeMode.DARK -> ThemeMode.AUTO
                    ThemeMode.AUTO -> ThemeMode.KEEP_THEME
                    ThemeMode.KEEP_THEME -> ThemeMode.LIGHT
                  }
                  currentThemeMode = nextTheme; LocalSettings.setString(context, LocalSettings.KEY_THEME_MODE, nextTheme.name)
                  TunnelVpnService.refreshNotification(context); showSavedPill(if (isFa) "پوسته: ${nextTheme.label}" else "Theme: ${nextTheme.label}")
                },
                QuickSettingItem(
                  "${strings["lang_label"] ?: "Language"} (${currentLanguage.name})",
                  if (isFa) "تغییر زبان بین English و فارسی" else "Switch between English and Persian",
                  "language lang english persian fa en زبان انگلیسی فارسی",
                  badge = "UI"
                ) {
                  val nextLang = if (currentLanguage == AppLanguage.EN) AppLanguage.FA else AppLanguage.EN
                  currentLanguage = nextLang; LocalSettings.setString(context, LocalSettings.KEY_LANGUAGE, nextLang.name)
                  showSavedPill(if (isFa) "زبان: ${nextLang.name}" else "Language: ${nextLang.name}")
                },
                QuickSettingItem(
                  "${strings["service_mode_title"] ?: "Service Mode"} (${currentServiceMode.name})",
                  if (isFa) "تغییر بین VPN کل سیستم و Proxy Only" else "Switch between System VPN and Local Proxy Only",
                  "service mode vpn proxy only socks5 پروکسی وی پی ان",
                  badge = "CORE"
                ) {
                  val nextMode = if (currentServiceMode == ServiceMode.VPN) ServiceMode.PROXY_ONLY else ServiceMode.VPN
                  currentServiceMode = nextMode; LocalSettings.setString(context, LocalSettings.KEY_SERVICE_MODE, nextMode.name)
                  reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["kill_switch"] ?: "Kill Switch", strings["kill_switch_sub"] ?: "", "kill switch block کیل سوییچ قطع", "SET", true, killSwitchEnabled) {
                  val nv = !killSwitchEnabled; killSwitchEnabled = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_KILL_SWITCH, nv); reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["enable_ipv6"] ?: "Enable IPv6", strings["enable_ipv6_sub"] ?: "", "enable ipv6 آی پی 6", "SET", true, enableIpv6) {
                  val nv = !enableIpv6; enableIpv6 = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_ENABLE_IPV6, nv)
                  if (!nv && preferIpv6) { preferIpv6 = false; LocalSettings.setBoolean(context, LocalSettings.KEY_PREFER_IPV6, false) }
                  reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["prefer_ipv6"] ?: "Prefer IPv6", strings["prefer_ipv6_sub"] ?: "", "prefer ipv6 اولویت آی پی 6", "SET", true, preferIpv6) {
                  val nv = !preferIpv6; preferIpv6 = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_PREFER_IPV6, nv)
                  if (nv && !enableIpv6) { enableIpv6 = true; LocalSettings.setBoolean(context, LocalSettings.KEY_ENABLE_IPV6, true) }
                  reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["local_dns"] ?: "Local DNS", strings["local_dns_sub"] ?: "", "local dns دی ان اس محلی", "SET", true, localDns) {
                  val nv = !localDns; localDns = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_LOCAL_DNS, nv); reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["fake_dns"] ?: "Fake DNS", strings["fake_dns_sub"] ?: "", "fake dns fakedns دی ان اس مجازی فیک", "SET", true, fakeDns) {
                  val nv = !fakeDns; fakeDns = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_FAKE_DNS, nv)
                  if (nv && !enableSniffing) { enableSniffing = true; LocalSettings.setBoolean(context, LocalSettings.KEY_SNIFFING, true) }
                  reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["tun_mode_title"] ?: "TUN Mode", strings["tun_mode_desc"] ?: "", "tun mode hevsocks5 تانل مود", "SET", true, tunModeEnabled) {
                  val nv = !tunModeEnabled; tunModeEnabled = nv; LocalSettings.setBoolean(context, "pref_enable_tun_mode", nv); CoreBridge.useHevTunMode = nv; reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["bypass_ir"] ?: "Bypass Domestic LAN", strings["bypass_ir_sub"] ?: "", "bypass domestic lan ir iran عبور مستقیم داخلی ایران", "SET", true, bypassDomestic) {
                  val nv = !bypassDomestic; bypassDomestic = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_BYPASS_IR, nv); reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["doh_shield"] ?: "DoH Shield", strings["doh_shield_sub"] ?: "", "doh shield dns https سپر امنیتی", "SET", true, enableDoH) {
                  val nv = !enableDoH; enableDoH = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_ENABLE_DOH, nv); reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["allow_lan"] ?: "Allow LAN Sharing", strings["allow_lan_sub"] ?: "", "allow lan sharing wifi hotspot اشتراک شبکه محلی وای فای", "SET", true, allowLan) {
                  val nv = !allowLan; allowLan = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_ALLOW_LAN, nv); reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["local_proxy_title"] ?: "Local Proxy", "SOCKS5 127.0.0.1:${localProxyPortText.ifBlank { "10808" }}", "local proxy socks5 port 10806 10808 پروکسی محلی", "SET", true, enableLocalProxy) {
                  val nv = !enableLocalProxy; enableLocalProxy = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_ENABLE_LOCAL_PROXY, nv); reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["sniffing"] ?: "Domain Sniffing", strings["sniffing_sub"] ?: "", "domain sniffing tls http تشخیص دامنه", "SET", true, enableSniffing) {
                  val nv = !enableSniffing; enableSniffing = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_SNIFFING, nv); reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["mux"] ?: "Multiplexing (Mux)", strings["mux_sub"] ?: "", "mux multiplexing مولتی پلکس", "SET", true, enableMux) {
                  val nv = !enableMux; enableMux = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_MUX, nv); reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["fragment_title"] ?: "Fragment Setting", strings["fragment_sub"] ?: "", "fragment tlshello split dpi فرگمنت", "SET", true, enableFragment) {
                  val nv = !enableFragment; enableFragment = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_ENABLE_FRAGMENT, nv); reconnectFromQuickSearch()
                },
                QuickSettingItem(strings["two_col_title"] ?: "Use two column layout", strings["two_col_sub"] ?: "", "use two column layout grid دو ستونه", "UI", true, useTwoColumnLayout) {
                  val nv = !useTwoColumnLayout; useTwoColumnLayout = nv; LocalSettings.setBoolean(context, "use_two_column_layout", nv)
                },
                QuickSettingItem(strings["auto_connect"] ?: "Auto-connect on Boot", strings["auto_connect_sub"] ?: "", "auto connect boot اتصال خودکار بوت", "SET", true, autoConnect) {
                  val nv = !autoConnect; autoConnect = nv; LocalSettings.setBoolean(context, LocalSettings.KEY_AUTO_CONNECT, nv)
                },
                QuickSettingItem("${strings["mtu_label"] ?: "MTU"} (${mtuValue.toInt()} Byte)", if (isFa) "تنظیم اندازه بسته شبکه در تنظیمات" else "Open Settings to adjust MTU & Ports", "mtu network interface settings تنظیمات بسته شبکه", "SET") {
                  currentTab = 1
                },
                QuickSettingItem(if (isFa) "تفکیک برنامه‌ها (Split Tunneling)" else "Split Tunneling (App Filter)", if (isFa) "انتخاب برنامه‌ها برای عبور یا دور زدن VPN" else "Select per-app VPN bypass", "split tunnel app تفکیک برنامه", "SET") {
                  showAppFilterDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(if (isFa) "تنظیمات مسیریابی (Routing Setting)" else "Routing Setting", if (isFa) "استراتژی دامنه و قوانین مسیریابی" else "Domain strategy & routing rules", "routing domain strategy روتینگ مسیریابی", "SET") {
                  showRoutingSettingDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(if (isFa) "مدیریت اشتراک‌ها (Subscription)" else "Subscription Group Setting", if (isFa) "افزودن و بروزرسانی لینک‌های سابسکریپشن" else "Manage subscription URLs", "subscription sub url سابسکریپشن اشتراک", "SET") {
                  showSubscriptionDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(if (isFa) "پشتیبان‌گیری و بازیابی (Backup)" else "Backup and Restore", if (isFa) "ذخیره یا بازیابی فایل پشتیبان" else "Export or restore full backup", "backup restore بکاپ پشتیبان بازیابی", "SET") {
                  showBackupRestoreDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(if (isFa) "بررسی بروزرسانی (App & Cores)" else "Check for Update (App & Cores)", if (isFa) "آپدیت خود برنامه و هسته‌ها از گیت‌هاب" else "Update KeepConnect App & Core engines from GitHub", "update version app core آپدیت بروزرسانی", "SET") {
                  showCheckUpdateDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                },
                QuickSettingItem(if (isFa) "درباره KeepConnect" else "About KeepConnect", if (isFa) "اطلاعات نسخه و منابع برنامه" else "Version & resources", "about keepconnect درباره", "INFO") {
                  showAboutKeepConnectDialog = true; showUniversalSearchDialog = false; serverSearchQuery = ""
                }
              ).filter { item ->
                val terms = activeQuery.split(" ").filter { it.isNotBlank() }
                val hay = "${item.title} ${item.sub} ${item.keywords} ${item.badge}".lowercase()
                terms.all { t -> hay.contains(t) }
              }.take(8)
              if (allQuickSettings.isNotEmpty()) {
                Column(
                  modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 260.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(bottom = 6.dp),
                  verticalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                  allQuickSettings.forEach { item ->
                    Surface(
                      color = AppTheme.SurfaceCard,
                      shape = RoundedCornerShape(10.dp),
                      border = androidx.compose.foundation.BorderStroke(0.9.dp, AppTheme.BorderSubtle),
                      modifier = Modifier
                        .fillMaxWidth()
                        .clickable { item.onToggleOrClick() }
                    ) {
                      Row(
                        modifier = Modifier
                          .fillMaxWidth()
                          .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                      ) {
                        Row(
                          modifier = Modifier.weight(1f).padding(end = 8.dp),
                          verticalAlignment = Alignment.CenterVertically,
                          horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                          Surface(
                            color = if (AppTheme.isLight) Color(0xFFEAF2F1) else Color(0xFF0A2426),
                            shape = RoundedCornerShape(5.dp),
                            border = androidx.compose.foundation.BorderStroke(0.6.dp, AppTheme.AccentTeal.copy(alpha = 0.5f))
                          ) {
                            Text(
                              text = item.badge,
                              color = AppTheme.AccentTeal,
                              fontSize = 8.5.sp,
                              fontWeight = FontWeight.ExtraBold,
                              fontFamily = FontFamily.Monospace,
                              modifier = Modifier.padding(horizontal = 5.dp, vertical = 2.dp)
                            )
                          }
                          Column(modifier = Modifier.weight(1f)) {
                            Text(
                              text = item.title,
                              color = AppTheme.GrayLight,
                              fontSize = 12.sp,
                              fontWeight = FontWeight.Bold,
                              maxLines = 1,
                              overflow = TextOverflow.Ellipsis
                            )
                            Text(
                              text = item.sub,
                              color = AppTheme.GrayMuted,
                              fontSize = 10.sp,
                              maxLines = 1,
                              overflow = TextOverflow.Ellipsis
                            )
                          }
                        }
                        if (item.isSwitch) {
                          Switch(
                            checked = item.checked,
                            onCheckedChange = { item.onToggleOrClick() },
                            colors = SwitchDefaults.colors(
                              checkedThumbColor = Color.White,
                              checkedTrackColor = Color(0xFF024F4D),
                              checkedBorderColor = Color(0xFF0F766E)
                            )
                          )
                        } else {
                          Text(
                            text = if (isFa) "باز کردن ›" else "Open ›",
                            color = AppTheme.AccentTeal,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.ExtraBold
                          )
                        }
                      }
                    }
                  }
                }
              }}
                        AnimatedVisibility(
                            visible = isMarkMode,
                            enter = expandVertically(tween(160)) + fadeIn(tween(140)),
                            exit = shrinkVertically(tween(140)) + fadeOut(tween(100))
                        ) {
                            val allDisplayedMarked = displayedServers.isNotEmpty() && displayedServers.all { markedServerIds.contains(it.id) }
                            Surface(
                                color = if (AppTheme.isLight) Color(0xFFECEFED) else Color(0xFF051421), shape = RoundedCornerShape(10.dp),
                                border = androidx.compose.foundation.BorderStroke(1.dp, Color(0xFF2DD4BF).copy(alpha = 0.65f)),
                                modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp)
                            ) {
                                Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Surface(
                                            color = if (allDisplayedMarked) Color(0xFF2DD4BF) else Color(0x55024F4D),
                                            shape = RoundedCornerShape(6.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, Color(0xFF2DD4BF)),
                                            modifier = Modifier.clickable {
                                                pushMarkState()
                                                if (allDisplayedMarked) {
                                                    markedServerIds.clear()
                                                    markHistoryStack.clear()
                                                } else {
                                                    displayedServers.forEach { srv -> if (!markedServerIds.contains(srv.id)) markedServerIds.add(srv.id) }
                                                }
                                            }
                                        ) {
                                            Row(modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                                Icon(if (allDisplayedMarked) Icons.Default.CheckBox else Icons.Default.CheckBoxOutlineBlank, contentDescription = null, tint = if (allDisplayedMarked) Color(0xFF090A0C) else Color(0xFF2DD4BF), modifier = Modifier.size(13.dp))
                                                Text(text = if (allDisplayedMarked) (if (isFa) "لغو انتخاب" else "Unmark") else (if (isFa) "انتخاب همه" else "Mark All"), color = if (allDisplayedMarked) Color(0xFF090A0C) else Color(0xFF2DD4BF), fontSize = 10.sp, fontWeight = FontWeight.ExtraBold)
                                            }
                                        }
                                        Text(text = "${markedServerIds.size}", color = AppTheme.GrayLight, fontSize = 11.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                                    }

                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                        Box(contentAlignment = Alignment.Center, modifier = Modifier.size(26.dp).clip(RoundedCornerShape(6.dp)).background(Color(0x2210B981)).border(0.7.dp, Color(0xFF34D399), RoundedCornerShape(6.dp)).clickable { markedServerIds.toList().forEach { id -> togglePinForServer(id) } }) {
                                            Icon(Icons.Default.PushPin, contentDescription = null, tint = Color(0xFF34D399), modifier = Modifier.size(14.dp))
                                        }
                                        Box(contentAlignment = Alignment.Center, modifier = Modifier.size(26.dp).clip(RoundedCornerShape(6.dp)).background(Color(0x55024F4D)).border(0.7.dp, Color(0xFF14B8A6), RoundedCornerShape(6.dp)).clickable {
                                            val markedNodes = servers.filter { markedServerIds.contains(it.id) && !it.isVipLocked }
                                            if (markedNodes.size == 1) serverForQrShare = markedNodes.first()
                                            else if (markedNodes.isNotEmpty()) {
                                                val joined = markedNodes.joinToString("\n") { it.rawConfig }
                                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                cm.setPrimaryClip(ClipData.newPlainText("Marked Configs", joined))
                                                KpcToast.makeText(context, "${markedNodes.size} configs copied ✓", Toast.LENGTH_SHORT).show()
                                            }
                                        }) {
                                            Icon(Icons.Default.Share, contentDescription = null, tint = Color(0xFF14B8A6), modifier = Modifier.size(14.dp))
                                        }
                                        Box(contentAlignment = Alignment.Center, modifier = Modifier.size(26.dp).clip(RoundedCornerShape(6.dp)).background(Color(0x22F87171)).border(0.7.dp, Color(0xFFF87171), RoundedCornerShape(6.dp)).clickable {
                                            val toRemove = markedServerIds.toSet()
                                            servers.removeAll { toRemove.contains(it.id) }
                                            pinnedServerIds.removeAll(toRemove); savePinnedIds(); markedServerIds.clear(); markHistoryStack.clear()
                                            if (servers.none { it.id == selectedServerId }) {
                                                selectedServerId = servers.firstOrNull()?.id ?: ""
                                                LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, selectedServerId)
                                            }
                                            LocalSettings.saveServers(context, servers)
                                        }) {
                                            Icon(Icons.Default.DeleteOutline, contentDescription = null, tint = Color(0xFFF87171), modifier = Modifier.size(15.dp))
                                        }
                                        Box(contentAlignment = Alignment.Center, modifier = Modifier.size(26.dp).clip(RoundedCornerShape(6.dp)).background(if (AppTheme.isLight) Color(0xFFD6DDD9) else Color(0xFF1E293B)).clickable { markedServerIds.clear(); markHistoryStack.clear() }) {
                                            Icon(Icons.Default.Close, contentDescription = null, tint = AppTheme.GrayLight, modifier = Modifier.size(14.dp))
                                        }
                                    }
                                }
                            }
                        }

                        Column(modifier = Modifier.weight(1f).fillMaxWidth()) {
                            if (servers.isNotEmpty()) {
                KpcServersStatusHeader(
                  successCount = filteredServers.count { it.pingMs > 0 },
                  timeoutCount = filteredServers.count { it.pingMs <= 0 },
                  selectedMode = kpcServerFilterMode,
                  isMenuExpanded = kpcServerFilterMenuExpanded,
                  isPinging = isTestingPings,
                  onToggleMenu = { kpcServerFilterMenuExpanded = !kpcServerFilterMenuExpanded },
                  onSelectMode = { mode -> kpcServerFilterMode = mode; kpcServerFilterMenuExpanded = false },
                  onSortByPing = {
                    kpcServerFilterMenuExpanded = false
                    val sorted = servers.toList().sortedWith(
                      compareBy<ServerNode> { if (it.pingMs > 0) 0 else 1 }
                        .thenBy { if (it.pingMs > 0) it.pingMs else Int.MAX_VALUE }
                    )
                    servers.clear(); servers.addAll(sorted)
                    LocalSettings.saveServers(context, servers)
                    KpcToast.makeText(context, if (isFa) "بر اساس پینگ مرتب شد ✓" else "Sorted by Ping ✓", Toast.LENGTH_SHORT).show()
                  },
                  onTcpingAll = {
                    kpcServerFilterMenuExpanded = false
                    if (!isTestingPings && servers.isNotEmpty()) {
                      isTestingPings = true
                      coroutineScope.launch(Dispatchers.IO) {
                        val snapshot = servers.toList()
                        withContext(Dispatchers.Main) { snapshot.forEach { pingingMap[it.id] = true } }
                        val pool = java.util.concurrent.Executors.newFixedThreadPool(8)
                        val latch = java.util.concurrent.CountDownLatch(snapshot.size)
                        val okCount = java.util.concurrent.atomic.AtomicInteger(0)
                        for (node in snapshot) {
                          pool.execute {
                            try {
                              val rtt = CoreBridge.measureTcpPing(node.rawConfig, 2500).toInt().let {
                                if (it > 0) it else PingHelper.measureTcpHandshake(node.address, node.port, 2500)
                              }
                              if (rtt > 0) okCount.incrementAndGet()
                              val finalRtt = if (rtt > 0) rtt else -1
                              android.os.Handler(android.os.Looper.getMainLooper()).post {
                                val idx = servers.indexOfFirst { it.id == node.id }
                                if (idx != -1) servers[idx] = servers[idx].copy(pingMs = finalRtt)
                                pingingMap[node.id] = false
                              }
                            } finally {
                              latch.countDown()
                            }
                          }
                        }
                        try { latch.await(15L, java.util.concurrent.TimeUnit.SECONDS) } catch (_: Throwable) {}
                        try { pool.shutdownNow() } catch (_: Throwable) {}
                        withContext(Dispatchers.Main) {
                          LocalSettings.saveServers(context, servers)
                          isTestingPings = false
                          KpcToast.makeText(
                            context,
                            if (isFa) "تست Tcping کامل شد (${okCount.get()}/${snapshot.size} سالم) ✓" else "Tcping All done (${okCount.get()}/${snapshot.size} OK) ✓",
                            Toast.LENGTH_SHORT
                          ).show()
                        }
                      }
                    }
                  },
                  onDeleteInvalid = {
                    kpcServerFilterMenuExpanded = false
                    val invalidIds = servers.filter { srv ->
                      val isJson = srv.rawConfig.trim().startsWith("{")
                      val unparseable = !isJson && ConfigParser.parse(srv.rawConfig) == null
                      srv.pingMs <= 0 || unparseable
                    }.map { it.id }.toSet()
                    if (invalidIds.isEmpty()) {
                      KpcToast.makeText(context, if (isFa) "کانفیگ نامعتبر یا تایم‌اوتی یافت نشد" else "No invalid configurations found", Toast.LENGTH_SHORT).show()
                    } else {
                      servers.removeAll { invalidIds.contains(it.id) }
                      markedServerIds.removeAll(invalidIds)
                      pinnedServerIds.removeAll(invalidIds)
                      savePinnedIds()
                      if (servers.none { it.id == selectedServerId }) {
                        selectedServerId = servers.firstOrNull()?.id ?: ""
                        LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, selectedServerId)
                      }
                      LocalSettings.saveServers(context, servers)
                      KpcToast.makeText(
                        context,
                        if (isFa) "${invalidIds.size} کانفیگ نامعتبر حذف شد ✓" else "Deleted ${invalidIds.size} invalid config(s) ✓",
                        Toast.LENGTH_SHORT
                      ).show()
                    }
                  },
                  onExportAll = {
                    kpcServerFilterMenuExpanded = false
                    val exportable = servers.filter { !it.isVipLocked }
                    if (exportable.isEmpty()) {
                      KpcToast.makeText(
                        context,
                        if (isFa) "کانفیگ‌های قفل‌شده قابل کپی نیستند 🔒" else "Locked configs cannot be copied 🔒",
                        Toast.LENGTH_SHORT
                      ).show()
                    } else {
                      val allConfigs = exportable.joinToString("\n") { it.rawConfig }
                      val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                      cm.setPrimaryClip(ClipData.newPlainText("KeepConnect_Configs", allConfigs))
                      KpcToast.makeText(
                        context,
                        if (isFa) "${exportable.size} کانفیگ در کلیپ‌بورد کپی شد ✓" else "Exported ${exportable.size} config(s) to clipboard ✓",
                        Toast.LENGTH_SHORT
                      ).show()
                    }
                  },
                  onUpdateSubscription = {
                    kpcServerFilterMenuExpanded = false
                    val savedSubs = SubscriptionManager.loadSubscriptions(context)
                    if (savedSubs.isEmpty()) {
                      showSubscriptionDialog = true
                      KpcToast.makeText(context, if (isFa) "ابتدا لینک اشتراک (سابسکریپشن) اضافه کنید" else "No subscriptions saved — add one here", Toast.LENGTH_SHORT).show()
                    } else {
                      KpcToast.makeText(context, if (isFa) "⏳ در حال بروزرسانی اشتراک‌ها..." else "⏳ Updating subscriptions...", Toast.LENGTH_SHORT).show()
                      coroutineScope.launch {
                        var addedCount = 0
                        val timeStr = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US).format(java.util.Date())
                        for (i in savedSubs.indices) {
                          try {
                            val fetched = SubscriptionManager.fetchConfigsFromUrl(savedSubs[i].url)
                            if (fetched.isNotEmpty()) {
                              fetched.forEach { node ->
                                if (servers.none { it.rawConfig == node.rawConfig }) {
                                  servers.add(node)
                                  addedCount++
                                }
                              }
                              savedSubs[i] = savedSubs[i].copy(lastUpdated = "$timeStr (${fetched.size} configs)")
                            }
                          } catch (_: Throwable) {}
                        }
                        SubscriptionManager.saveSubscriptions(context, savedSubs)
                        if (selectedServerId.isEmpty() && servers.isNotEmpty()) {
                          selectedServerId = servers.first().id
                          LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, selectedServerId)
                        }
                        LocalSettings.saveServers(context, servers)
                        KpcToast.makeText(
                          context,
                          if (isFa) "✓ اشتراک‌ها بروزرسانی شد ($addedCount کانفیگ جدید)" else "✓ Subscriptions updated ($addedCount new config(s))",
                          Toast.LENGTH_SHORT
                        ).show()
                      }
                    }
                  }
                )
                                val canScrollList by remember(serverListState) {
                                    derivedStateOf { serverListState.canScrollForward || serverListState.canScrollBackward }
                                }
                                Box(
                                    modifier = Modifier
                                        .weight(1f)
                                        .fillMaxWidth()
                                        .onSizeChanged { sz ->
                                            listWidthPx = sz.width.toFloat()
                                            listHeightPx = sz.height.toFloat()
                                        }
                                        .pointerInput(Unit) {
                                            detectDragGesturesAfterLongPress(
                                                onDragStart = { startOffset ->
                                                    val hit = findServerHitAt(startOffset.x, startOffset.y) ?: return@detectDragGesturesAfterLongPress
                                                    hapticFeedback.performHapticFeedback(HapticFeedbackType.LongPress)
                                                    draggingServerId = hit.first
                                                    dragStartFingerX = startOffset.x
                                                    dragStartFingerY = startOffset.y
                                                    dragFingerX = startOffset.x
                                                    dragFingerY = startOffset.y
                                                    dragGrabOffsetX = startOffset.x - hit.second
                                                    dragGrabOffsetY = startOffset.y - hit.third
                                                    didDragMove = false
                                                    lastSwapMs = 0L
                                                },
                                                onDrag = { change, _ ->
                                                    if (draggingServerId == null) return@detectDragGesturesAfterLongPress
                                                    change.consume()
                                                    dragFingerX = change.position.x
                                                    dragFingerY = change.position.y
                                                    if (!didDragMove && kotlin.math.hypot((dragFingerX - dragStartFingerX).toDouble(), (dragFingerY - dragStartFingerY).toDouble()) > 18.0) {
                                                        didDragMove = true
                                                    }
                                                    tryReorderAtFinger()
                                                },
                                                onDragEnd = {
                                                    val moved = didDragMove
                                                    val activeId = draggingServerId
                                                    draggingServerId = null
                                                    didDragMove = false
                                                    if (moved && activeId != null) {
                                                        if (pinnedServerIds.contains(activeId)) {
                                                            val newPinnedOrder = servers.filter { pinnedServerIds.contains(it.id) }.map { it.id }
                                                            pinnedServerIds.clear()
                                                            pinnedServerIds.addAll(newPinnedOrder)
                                                            savePinnedIds()
                                                        }
                                                        LocalSettings.saveServers(context, servers)
                                                    } else if (activeId != null) {
                                                        pushMarkState()
                                                        if (markedServerIds.contains(activeId)) markedServerIds.remove(activeId) else markedServerIds.add(activeId)
                                                        if (markedServerIds.isEmpty()) markHistoryStack.clear()
                                                    }
                                                },
                                                onDragCancel = {
                                                    val moved = didDragMove
                                                    draggingServerId = null
                                                    didDragMove = false
                                                    if (moved) {
                                                        LocalSettings.saveServers(context, servers)
                                                    }
                                                }
                                            )
                                        }
                                ) {
                                    LazyColumn(
                                        state = serverListState,
                                        userScrollEnabled = (draggingServerId == null),
                                        modifier = Modifier.fillMaxSize().padding(end = if (canScrollList) 5.dp else 0.dp),
                                        verticalArrangement = Arrangement.spacedBy(6.dp),
                                        contentPadding = PaddingValues(top = 3.dp, bottom = 6.dp)
                                    ) {
                                        if (useTwoColumnLayout) {
                                            val rows = displayedServers.chunked(2)
                                            itemsIndexed(rows, key = { rIdx, row -> "${rIdx}_${row[0].id}_${row.getOrNull(1)?.id.orEmpty()}" }) { _, rowItems ->
                                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                                    StandardServerCardItem(server = rowItems[0], compactMode = true, modifier = Modifier.weight(1f))
                                                    if (rowItems.size > 1) StandardServerCardItem(server = rowItems[1], compactMode = true, modifier = Modifier.weight(1f))
                                                    else Spacer(modifier = Modifier.weight(1f))
                                                }
                                            }
                                        } else {
                                            itemsIndexed(displayedServers, key = { idx, server -> "${server.id}_$idx" }) { _, server ->
                                                StandardServerCardItem(server = server, compactMode = false)
                                            }
                                        }
                                    }

                                    if (canScrollList) {
                                        val totalRows = if (useTwoColumnLayout) (displayedServers.size + 1) / 2 else displayedServers.size
                                        val scrollProgress by remember(serverListState, totalRows) {
                                            derivedStateOf {
                                                val visibleCount = serverListState.layoutInfo.visibleItemsInfo.size.coerceAtLeast(1)
                                                val maxFirst = (totalRows - visibleCount).coerceAtLeast(1)
                                                (serverListState.firstVisibleItemIndex.toFloat() / maxFirst.toFloat()).coerceIn(0f, 1f)
                                            }
                                        }
                                        Box(modifier = Modifier.align(Alignment.CenterEnd).fillMaxHeight().padding(vertical = 4.dp).width(3.dp).clip(RoundedCornerShape(2.dp)).background(if (AppTheme.isLight) Color(0xFFD6DDD9) else Color(0xFF1E293B))) {
                                            Box(
                                                modifier = Modifier.fillMaxWidth().fillMaxHeight(0.22f)
                                                    .align(androidx.compose.ui.BiasAlignment(horizontalBias = 0f, verticalBias = (scrollProgress * 2f) - 1f))
                                                    .clip(RoundedCornerShape(2.dp)).background(Color(0xFF024F4D))
                                            )
                                        }
                                    }
                                }
                            }
                        }
                        Column(modifier = Modifier.fillMaxWidth().padding(top = 4.dp, bottom = 10.dp), horizontalAlignment = androidx.compose.ui.AbsoluteAlignment.Right) {
                            CyberGraphicalConnectDeck(
                                isConnected = isConnected,
                                onToggleConnect = {
                                    if (isConnected) {
                                        stopActiveService()
                                    } else {
                                        if (currentServiceMode == ServiceMode.PROXY_ONLY) {
                                            startActiveService()
                                        } else {
                                            val prep = VpnService.prepare(context)
                                            if (prep != null) vpnPermissionLauncher.launch(prep)
                                            else startActiveService()
                                        }
                                    }
                                }
                            )
                        }
                    }
                } else {
                    fun reconnectIfCurrentlyActive(savedLabel: String = "") {
                        ConfigGenerator.syncRoutingPrefs(context)
                        CoreBridge.customMtuSize = ConfigGenerator.customMtu
                        showSavedPill(savedLabel)
                        if (isConnected) {
                            val activeSrv = servers.find { it.id == selectedServerId } ?: servers.firstOrNull()
                            if (activeSrv != null) TunnelVpnService.start(context, activeSrv.rawConfig, bypassDomestic)
                        }
                    }

                    Settings3DScreen(
                        strings = strings,
                        isFa = isFa,
                        serverSearchQuery = serverSearchQuery,
                        enableIpv6 = enableIpv6,
                        preferIpv6 = preferIpv6,
                        localDns = localDns,
                        fakeDns = fakeDns,
                        mtuValue = mtuValue,
                        enableSniffing = enableSniffing,
                        bypassDomestic = bypassDomestic,
                        enableDoH = enableDoH,
                        killSwitchEnabled = killSwitchEnabled,
                        autoFailoverEnabled = autoFailoverEnabled,
                        allowLan = allowLan,
                        selectedCoreEngine = selectedCoreEngine,
                        tunModeEnabled = tunModeEnabled,
                        enableLocalProxy = enableLocalProxy,
                        currentServiceMode = currentServiceMode,
                        localProxyPortText = localProxyPortText,
                        enableMux = enableMux,
                        muxConcurrencyText = muxConcurrencyText,
                        muxXudpConcurrencyText = muxXudpConcurrencyText,
                        muxQuicHandling = muxQuicHandling,
                        remoteDns = remoteDns,
                        domesticDns = domesticDns,
                        enableFragment = enableFragment,
                        fragmentPackets = fragmentPackets,
                        fragmentLength = fragmentLength,
                        fragmentInterval = fragmentInterval,
                        fragmentMaxSplit = fragmentMaxSplit,
                        useTwoColumnLayout = useTwoColumnLayout,
                        currentLanguage = currentLanguage,
                        currentThemeMode = currentThemeMode,
                        autoConnect = autoConnect,
                        onEnableIpv6Change = { enableIpv6 = it },
                        onPreferIpv6Change = { preferIpv6 = it },
                        onLocalDnsChange = { localDns = it },
                        onFakeDnsChange = { fakeDns = it },
                        onMtuChange = { mtuValue = it },
                        onEnableSniffingChange = { enableSniffing = it },
                        onBypassDomesticChange = { bypassDomestic = it },
                        onEnableDoHChange = { enableDoH = it },
                        onKillSwitchChange = { killSwitchEnabled = it },
                        onAutoFailoverChange = { autoFailoverEnabled = it },
                        onAllowLanChange = { allowLan = it },
                        onOpenWifiShare = { showWifiShareDialog = true },
                        onOpenGpsSpoof = { showGpsSpoofDialog = true },
                        onCoreEngineChange = { selectedCoreEngine = it },
                        onTunModeChange = { tunModeEnabled = it },
                        onEnableLocalProxyChange = { enableLocalProxy = it },
                        onServiceModeChange = { currentServiceMode = it },
                        onLocalProxyPortChange = { localProxyPortText = it },
                        onEnableMuxChange = { enableMux = it },
                        onMuxConcurrencyChange = { muxConcurrencyText = it },
                        onMuxXudpConcurrencyChange = { muxXudpConcurrencyText = it },
                        onMuxQuicHandlingChange = { muxQuicHandling = it },
                        onRemoteDnsChange = { remoteDns = it },
                        onDomesticDnsChange = { domesticDns = it },
                        onEnableFragmentChange = { enableFragment = it },
                        onFragmentPacketsChange = { fragmentPackets = it },
                        onFragmentLengthChange = { fragmentLength = it },
                        onFragmentIntervalChange = { fragmentInterval = it },
                        onFragmentMaxSplitChange = { fragmentMaxSplit = it },
                        onTwoColChange = { useTwoColumnLayout = it },
                        onLanguageChange = { currentLanguage = it },
                        onThemeModeChange = { currentThemeMode = it },
                        onAutoConnectChange = { autoConnect = it },
                        onReconnectIfActive = { reconnectIfCurrentlyActive(it) },
                        onShowSavedPill = { showSavedPill(it) }
                    )
                }

                Settings3DNotificationBanner(
                    message = savedPillMessage,
                    seq = savedPillSeq,
                    isFa = isFa,
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(bottom = 20.dp)
                        .zIndex(1000f),
                    onDismiss = { savedPillMessage = null }
                )
                LaunchedEffect(currentTab, showRoutingSettingDialog) {
                    KpcToast.isSettingsOpen = (currentTab == 1) || showRoutingSettingDialog
                }
                KpcToastHost(modifier = Modifier.align(Alignment.BottomCenter).padding(start = 16.dp, end = 16.dp, bottom = 20.dp).zIndex(999f))
                }
            }
        }
    }

  if (showKeepConfigSheet) {
    fun fetchFromKeepConfigSheet(protoKey: String, protoLabel: String) {
      if (isFetchingVipProto != null) return
      isFetchingVipProto = protoKey
      coroutineScope.launch {
        val nodes = withContext(Dispatchers.IO) {
          com.example.vpnclient.core.VipConfigVault.fetchVipConfigs(context, protoKey)
        }
        isFetchingVipProto = null
        if (nodes.isNotEmpty()) {
          kpcServerFilterMode = 0
          if (protoKey == "all") {
            servers.removeAll { it.isVipLocked }
          }
          nodes.forEach { n ->
            if (servers.none { it.rawConfig == n.rawConfig }) servers.add(n)
          }
          val firstNode = nodes.first()
          val selId = servers.firstOrNull { it.rawConfig == firstNode.rawConfig }?.id ?: firstNode.id
          selectedServerId = selId
          LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, selId)
          LocalSettings.saveServers(context, servers)
          showKeepConfigSheet = false
          KpcToast.makeText(
            context,
            if (isFa) "✓ ${nodes.size} کانفیگ رایگان $protoLabel دریافت شد 🔒" else "✓ Received ${nodes.size} free $protoLabel config(s) 🔒",
            Toast.LENGTH_SHORT
          ).show()
        } else {
          val err = com.example.vpnclient.core.VipConfigVault.lastFetchError.ifBlank {
            if (isFa) "✗ سرور در دسترس نیست؛ دوباره تلاش کنید" else "✗ Server unreachable; try again"
          }
          KpcToast.makeText(context, err, Toast.LENGTH_SHORT).show()
        }
      }
    }
    ModalBottomSheet(
      onDismissRequest = { if (isFetchingVipProto == null) showKeepConfigSheet = false },
      containerColor = kpcSculptedSheetContainerColor()
    ) {
      Column(
        modifier = Modifier
          .fillMaxWidth()
          .verticalScroll(rememberScrollState())
          .padding(horizontal = 16.dp)
          .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
      ) {
        KpcSculptedHeaderCard(
          title = if (isFa) "دریافت کانفیگ رایگان (KeepConfig)" else "KeepConfig Free Servers",
          subtitle = if (isFa) "اتصال سریع، رمزنگاری‌شده و بدون نیاز به تنظیمات" else "1-tap instant locked configs — zero setup",
          icon = Icons.Rounded.Bolt,
          colorStart = Color(0xFF14B8A6),
          colorEnd = Color(0xFF0284C7),
          badgeText = "FREE"
        )
        Settings3DCard(accent = Color(0xFF10B981)) {
          KpcSculptedPrimaryButton(
            label = if (isFetchingVipProto == "all") {
              if (isFa) "در حال دریافت..." else "Fetching..."
            } else {
              if (isFa) "دریافت سریع همه کانفیگ‌ها" else "Get All Free Configs"
            },
            icon = Icons.Rounded.Bolt,
            colorStart = Color(0xFF10B981),
            colorEnd = Color(0xFF0D9488),
            enabled = isFetchingVipProto == null,
            isLoading = isFetchingVipProto == "all",
            modifier = Modifier.fillMaxWidth(),
            onClick = { fetchFromKeepConfigSheet("all", if (isFa) "همه" else "All") }
          )
          Settings3DSubDivider()
          Text(
            text = if (isFa) "یا انتخاب بر اساس پروتکل:" else "Or choose by protocol:",
            color = S3D.textMuted,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold
          )
          com.example.vpnclient.core.VipConfigVault.VIP_PROTOCOLS.chunked(2).forEach { pair ->
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
              pair.forEach { spec ->
                val isBusy = isFetchingVipProto == spec.key
                val tileShape = RoundedCornerShape(13.dp)
                Box(
                  modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .clip(tileShape)
                    .background(S3D.cardBaseDepth)
                    .padding(bottom = 2.5.dp)
                    .clickable(enabled = isFetchingVipProto == null) {
                      fetchFromKeepConfigSheet(spec.key, spec.title)
                    }
                ) {
                  Row(
                    modifier = Modifier
                      .fillMaxSize()
                      .clip(tileShape)
                      .background(Brush.verticalGradient(listOf(S3D.cardFaceTop, S3D.wellBg)))
                      .border(
                        width = 0.85.dp,
                        brush = Brush.verticalGradient(listOf(S3D.cardSpecularTop, S3D.teal.copy(alpha = 0.25f), S3D.cardSpecularBottom)),
                        shape = tileShape
                      )
                      .padding(horizontal = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                  ) {
                    Text(text = spec.title, color = S3D.textPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    if (isBusy) {
                      CircularProgressIndicator(modifier = Modifier.size(14.dp), color = S3D.teal, strokeWidth = 1.8.dp)
                    } else {
                      Box(
                        modifier = Modifier
                          .clip(RoundedCornerShape(6.dp))
                          .background(S3D.teal.copy(alpha = 0.16f))
                          .padding(horizontal = 6.dp, vertical = 2.dp)
                      ) {
                        Text(text = spec.badge, color = S3D.teal, fontSize = 9.2.sp, fontWeight = FontWeight.ExtraBold, fontFamily = FontFamily.Monospace)
                      }
                    }
                  }
                }
              }
              if (pair.size == 1) Spacer(modifier = Modifier.weight(1f))
            }
          }
        }
      }
    }
  }
  lockedDnsServerToConfigure?.let { lockedSrv ->
    LockedStormDnsResolverDialog(
      server = lockedSrv,
      onSaveResolvers = { newResolvers ->
        val idx = servers.indexOfFirst { it.id == lockedSrv.id }
        if (idx != -1) {
          val cur = servers[idx]
          val p = ConfigParser.parse(cur.rawConfig)?.also { ConfigParser.restoreAdvancedFields(it) }
          if (p != null) {
            val updatedRaw = p.copy(host = newResolvers).toRawConfig().ifBlank { cur.rawConfig }
            servers[idx] = cur.copy(rawConfig = updatedRaw, isVipLocked = true)
            LocalSettings.saveServers(context, servers)
            KpcToast.makeText(
              context,
              if (isFa) "✓ تنظیمات DNS ذخیره شد 🔒" else "✓ DNS resolvers updated 🔒",
              Toast.LENGTH_SHORT
            ).show()
            if (isConnected && selectedServerId == cur.id) {
              TunnelVpnService.start(context, updatedRaw, bypassDomestic)
            }
          }
        }
        lockedDnsServerToConfigure = null
      },
      onDismiss = { lockedDnsServerToConfigure = null }
    )
  }
  if (showAddProtocolSheet) {
    ModalBottomSheet(
      onDismissRequest = { showAddProtocolSheet = false },
      containerColor = kpcSculptedSheetContainerColor()
    ) {
      Column(
        modifier = Modifier
          .fillMaxWidth()
          .verticalScroll(rememberScrollState())
          .padding(horizontal = 16.dp)
          .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
      ) {
        KpcSculptedHeaderCard(
          title = if (isFa) "مرکز و عملیات کانفیگ‌ها" else "Config Hub & Actions",
          subtitle = if (isFa) "افزودن، اسکن، ساخت سفارشی و مدیریت لیست" else "Import, scan, build custom & manage configs",
          icon = Icons.Rounded.DashboardCustomize,
          colorStart = Color(0xFF06B6D4),
          colorEnd = Color(0xFF0D9488)
        )
        PlusMenuUniformCard(
          Icons.Rounded.Bolt, if (AppTheme.isLight) Color(0xFF1B4D3E) else Color(0xFF4ADE80),
          if (isFa) "دریافت کانفیگ رایگان (۱ کلیک)" else "Get Free Config (1-Tap)",
          if (isFa) "دریافت مستقیم و قفل‌شده بدون نیاز به تنظیمات" else "Instant free locked configs — zero setup"
        ) {
          showAddProtocolSheet = false
          if (isFetchingVipProto == null) {
            isFetchingVipProto = "all"
            coroutineScope.launch {
              val nodes = withContext(Dispatchers.IO) {
                com.example.vpnclient.core.VipConfigVault.fetchVipConfigs(context, "all")
              }
              isFetchingVipProto = null
              if (nodes.isNotEmpty()) {
                kpcServerFilterMode = 0
                servers.removeAll { it.isVipLocked }
                nodes.forEach { n -> if (servers.none { it.rawConfig == n.rawConfig }) servers.add(n) }
                val selId = servers.firstOrNull { it.rawConfig == nodes.first().rawConfig }?.id ?: nodes.first().id
                selectedServerId = selId
                LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, selId)
                LocalSettings.saveServers(context, servers)
                KpcToast.makeText(
                  context,
                  if (isFa) "✓ ${nodes.size} کانفیگ رایگان دریافت شد 🔒" else "✓ Received ${nodes.size} free config(s) 🔒",
                  Toast.LENGTH_SHORT
                ).show()
              } else {
                val err = com.example.vpnclient.core.VipConfigVault.lastFetchError.ifBlank {
                  if (isFa) "✗ سرور در دسترس نیست؛ دوباره تلاش کنید" else "✗ Server unreachable; try again"
                }
                KpcToast.makeText(context, err, Toast.LENGTH_SHORT).show()
              }
            }
          }
        }
        PlusMenuUniformCard(
          Icons.Rounded.QrCodeScanner, if (AppTheme.isLight) Color(0xFF1B4D3E) else Color(0xFF2DD4BF),
          if (isFa) "اسکن بارکد (QR Code)" else "Scan QR Code",
          if (isFa) "اسکن با دوربین یا انتخاب تصویر بارکد از گالری" else "Scan QR code via camera or pick image from gallery"
        ) {
          showAddProtocolSheet = false; showQrImportDialog = true
        }
        PlusMenuUniformCard(
          Icons.Rounded.ContentPaste, if (AppTheme.isLight) Color(0xFF059669) else Color(0xFF10B981),
          if (isFa) "افزودن از کلیپ‌بورد" else "Import from Clipboard",
          if (isFa) "خواندن مستقیم لینک یا JSON کانفیگ از حافظه کپی" else "Import config link or full JSON directly from clipboard"
        ) {
          val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
          val clip = clipboard.primaryClip
          val clipText = if (clip != null && clip.itemCount > 0) clip.getItemAt(0).coerceToText(context)?.toString()?.trim().orEmpty() else ""
          if (clipText.isNotEmpty()) importSingleConfig(clipText)
          else KpcToast.makeText(context, strings["toast_clipboard_empty"] ?: "Clipboard is empty", Toast.LENGTH_SHORT).show()
          showAddProtocolSheet = false
        }
        PlusMenuUniformCard(
          Icons.Rounded.DashboardCustomize, if (AppTheme.isLight) Color(0xFF047857) else Color(0xFF4ADE80),
          if (isFa) "ساخت کانفیگ سفارشی کامل" else "Create Full Custom",
          if (isFa) "ساخت کانفیگ دلخواه (VLESS، Aether، HY2، WARP، DNS و...)" else "Build custom VLESS, Aether, HY2, WARP, AWG or DNS config"
        ) {
          showAddProtocolSheet = false; isCreatingNewServer = true
          serverToEdit = ServerNode("new_" + System.currentTimeMillis(), "Custom Server", "", 443, "VLESS", "")
        }
        PlusMenuUniformCard(
          Icons.Rounded.DataObject, if (AppTheme.isLight) Color(0xFF6D28D9) else Color(0xFFA78BFA),
          if (isFa) "افزودن از JSON کامل / لینک" else "Import from Full JSON",
          if (isFa) "جای‌گذاری کانفیگ کامل JSON یا لینک خام" else "Paste full JSON config (Xray / Sing-box) or raw URI"
        ) {
          showAddProtocolSheet = false; showManualInputDialog = true
        }
        PlusMenuUniformCard(
          Icons.Rounded.UploadFile, if (AppTheme.isLight) Color(0xFFB45309) else Color(0xFFFBBF24),
          if (isFa) "افزودن از فایل" else "Import from File",
          if (isFa) "بارگذاری کانفیگ از فایل متنی، conf یا JSON" else "Load .json, .conf, or .txt configuration file"
        ) {
          showAddProtocolSheet = false; filePicker.launch(arrayOf("*/*"))
        }
        PlusMenuUniformCard(
          Icons.Rounded.DeleteSweep, if (AppTheme.isLight) Color(0xFFB91C1C) else Color(0xFFF87171),
          if (isFa) "حذف همه کانفیگ‌ها" else "Delete All Configs",
          if (isFa) "پاک کردن تمام کانفیگ‌های موجود در لیست" else "Remove all saved configurations from the list"
        ) {
          val removedCount = servers.size
          servers.clear(); selectedServerId = ""
          LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, "")
          LocalSettings.setString(context, "pinned_server_ids", "")
          LocalSettings.saveServers(context, servers)
          if (isConnected) { stopActiveService(); TunnelVpnService.stop(context) }
          KpcToast.makeText(context, if (isFa) "$removedCount کانفیگ حذف شد ✓" else "Deleted $removedCount configs ✓", Toast.LENGTH_SHORT).show()
          showAddProtocolSheet = false
        }
      }
    }
  }
    if (showQrImportDialog) {
        KpcSculptedPopupDialog(
            onDismiss = { showQrImportDialog = false },
            accent = Color(0xFF06B6D4),
            title = strings["import_qr"] ?: (if (isFa) "اسکن بارکد" else "Scan QR Code"),
            subtitle = if (isFa) "انتخاب منبع خواندن بارکد کانفیگ" else "Choose how to read your config QR",
            icon = Icons.Rounded.QrCodeScanner,
            colorStart = Color(0xFF06B6D4),
            colorEnd = Color(0xFF0D9488)
        ) {
            KpcSculptedActionRow(
                icon = Icons.Default.PhotoCamera,
                colorStart = Color(0xFF06B6D4),
                colorEnd = Color(0xFF0284C7),
                title = if (isFa) "اسکن با دوربین" else "Scan with Camera",
                subtitle = if (isFa) "اسکن مستقیم بارکد کانفیگ با دوربین گوشی" else "Scan QR code directly using camera"
            ) {
                showQrImportDialog = false
                cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
            }
            KpcSculptedActionRow(
                icon = Icons.Default.Image,
                colorStart = Color(0xFF14B8A6),
                colorEnd = Color(0xFF059669),
                title = if (isFa) "انتخاب تصویر بارکد از گالری" else "Pick QR Image from Gallery",
                subtitle = if (isFa) "خواندن بارکد از اسکرین‌شات یا عکس ذخیره‌شده" else "Decode QR code from saved screenshot/photo"
            ) {
                showQrImportDialog = false
                qrGalleryPicker.launch("image/*")
            }
            KpcSculptedSecondaryButton(
                label = strings["cancel"] ?: (if (isFa) "انصراف" else "Cancel"),
                accent = S3D.textMuted,
                modifier = Modifier.fillMaxWidth(),
                onClick = { showQrImportDialog = false }
            )
        }
    }

    serverForQrShare?.let { qrServer ->
        if (qrServer.isVipLocked) { serverForQrShare = null; return@let }
        val qrBitmap = remember(qrServer.rawConfig) { QrCodeHelper.generateQrBitmap(qrServer.rawConfig, 680) }
        Dialog(onDismissRequest = { serverForQrShare = null }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            KpcSculptedBackdrop {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(16.dp)
                        .verticalScroll(rememberScrollState()),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    KpcSculptedHeaderCard(
                        title = qrServer.name.ifBlank { qrServer.address },
                        subtitle = "${qrServer.protocol.uppercase()} • ${qrServer.address}:${qrServer.port}",
                        icon = Icons.Rounded.QrCodeScanner,
                        colorStart = Color(0xFF06B6D4),
                        colorEnd = Color(0xFF0D9488),
                        onDismiss = { serverForQrShare = null }
                    )
                    Settings3DCard(accent = Color(0xFF14B8A6)) {
                        Box(
                            modifier = Modifier.fillMaxWidth(),
                            contentAlignment = Alignment.Center
                        ) {
                            Surface(
                                color = Color.White,
                                shape = RoundedCornerShape(16.dp),
                                border = androidx.compose.foundation.BorderStroke(2.dp, Color(0xFF0D9488)),
                                modifier = Modifier.size(240.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center, modifier = Modifier.fillMaxSize().padding(12.dp)) {
                                    if (qrBitmap != null) Image(bitmap = qrBitmap.asImageBitmap(), contentDescription = "QR", modifier = Modifier.fillMaxSize())
                                    else Text(if (isFa) "خطای بارکد" else "QR Error", color = Color.Black, fontSize = 12.sp)
                                }
                            }
                        }
                        KpcSculptedWell(accent = S3D.teal) {
                            Text(
                                qrServer.rawConfig,
                                color = S3D.teal,
                                fontSize = 10.5.sp,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 4,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            KpcSculptedSecondaryButton(
                                label = strings["copy_link"] ?: (if (isFa) "کپی لینک" else "Copy Link"),
                                icon = Icons.Rounded.ContentCopy,
                                accent = S3D.textPrimary,
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    cm.setPrimaryClip(ClipData.newPlainText("Config Link", qrServer.rawConfig))
                                    KpcToast.makeText(context, strings["toast_copied"], Toast.LENGTH_SHORT).show()
                                }
                            )
                            KpcSculptedPrimaryButton(
                                label = if (isFa) "اشتراک‌گذاری" else "Share Link",
                                icon = Icons.Default.Share,
                                colorStart = Color(0xFF06B6D4),
                                colorEnd = Color(0xFF0D9488),
                                modifier = Modifier.weight(1f),
                                onClick = { QrCodeHelper.shareConfigLink(context, qrServer.name.ifBlank { qrServer.address }, qrServer.rawConfig) }
                            )
                        }
                    }
                }
            }
        }
    }

    if (showManualInputDialog) {
        KpcSculptedPopupDialog(
            onDismiss = { showManualInputDialog = false },
            accent = Color(0xFF8B5CF6),
            title = strings["manual_dialog_title"] ?: (if (isFa) "افزودن از JSON کامل / لینک" else "Import from JSON / Link"),
            subtitle = if (isFa) "جای‌گذاری کانفیگ JSON یا لینک خام" else "Paste full Xray/Sing-box JSON or raw URI",
            icon = Icons.Rounded.DataObject,
            colorStart = Color(0xFF8B5CF6),
            colorEnd = Color(0xFF6366F1)
        ) {
            OutlinedTextField(
                value = manualConfigText,
                onValueChange = { manualConfigText = it },
                label = { Text(strings["manual_input_hint"] ?: "کانفیگ کامل JSON یا لینک کانفیگ را وارد کنید", fontSize = 11.sp) },
                maxLines = 10,
                shape = RoundedCornerShape(13.dp),
                modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 260.dp),
                colors = kpcSculptedTextFieldColors(Color(0xFF8B5CF6))
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                KpcSculptedSecondaryButton(
                    label = strings["cancel"] ?: (if (isFa) "انصراف" else "Cancel"),
                    accent = S3D.textMuted,
                    modifier = Modifier.weight(1f),
                    onClick = { showManualInputDialog = false }
                )
                KpcSculptedPrimaryButton(
                    label = strings["submit_add"] ?: (if (isFa) "ثبت و افزودن" else "Import"),
                    icon = Icons.Rounded.Check,
                    colorStart = Color(0xFF8B5CF6),
                    colorEnd = Color(0xFF6366F1),
                    modifier = Modifier.weight(1.25f),
                    onClick = {
                        if (manualConfigText.isNotBlank()) {
                            importSingleConfig(manualConfigText.trim())
                            manualConfigText = ""
                            showManualInputDialog = false
                        }
                    }
                )
            }
        }
    }

    if (showCheckUpdateDialog) {
        CheckForUpdateDialog(onDismiss = { showCheckUpdateDialog = false })
    }
    startupVpsUpdate?.let { pendingUpd ->
        InAppVpsUpdatePromptDialog(
            update = pendingUpd,
            onDismiss = { if (!pendingUpd.forceUpdate) startupVpsUpdate = null }
        )
    }

    if (showBackupRestoreDialog) {
        BackupAndRestoreDialog(
            servers = servers,
            onDismiss = { showBackupRestoreDialog = false },
            onRestored = {
                selectedServerId = servers.firstOrNull()?.id ?: ""
                LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, selectedServerId)
            }
        )
    }

    if (showTerminalDialog) {
        com.example.vpnclient.core.KeepTerminalDialog(onDismiss = { showTerminalDialog = false })
    }
    if (showScannerSuiteDialog) {
        NetworkScannerSuiteDialog(
            servers = servers,
            selectedServerId = selectedServerId,
            onApplyCleanIpToSelected = { newIp, newPort ->
                val targetIdx = servers.indexOfFirst { it.id == selectedServerId }
                if (targetIdx != -1 && !servers[targetIdx].isVipLocked) {
                    val cur = servers[targetIdx]
                    val p = ConfigParser.parse(cur.rawConfig)?.also { ConfigParser.restoreAdvancedFields(it) }
                    val isFx = p?.protocol?.lowercase() in listOf("firefoxvpn", "fxvpn", "ffvpn")
                    val updatedRaw = when {
                        p != null && isFx -> {
                            com.example.vpnclient.core.FirefoxVpnEngine.applyPinnedIpHot(context, newIp)
                            p.copy(host = newIp).toRawConfig().ifBlank { cur.rawConfig }
                        }
                        p != null -> {
                            val isAetherFamily = p.protocol.lowercase() in listOf("aether", "gool", "tor-only", "aether-tor", "warp-tor", "masque", "masque-h2", "masque-http2", "warp-masque", "warp-psiphon", "psiphon", "cfon", "oblivion")
                            if (isAetherFamily) {
                                val nextIpVer = if (newIp.contains(":")) "IPv6" else if (p.aetherIpVersion.equals("IPv6", true)) "IPv4" else p.aetherIpVersion.ifBlank { "IPv4" }
                                p.copy(server = newIp, port = newPort, aetherIpVersion = nextIpVer, host = nextIpVer).toRawConfig().ifBlank { cur.rawConfig }
                            } else {
                                val keepSni = p.sni.ifBlank { if (!p.server.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$")) && !p.server.contains(":")) p.server else "" }
                                val keepHost = p.host.ifBlank { if (!p.server.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$")) && !p.server.contains(":")) p.server else "" }
                                p.copy(server = newIp, port = newPort, sni = keepSni, host = keepHost).toRawConfig().ifBlank { cur.rawConfig }
                            }
                        }
                        else -> cur.rawConfig
                    }
                    val updatedNode = if (isFx) cur.copy(rawConfig = updatedRaw)
                    else cur.copy(address = newIp, port = newPort, rawConfig = updatedRaw, countryFlag = GeoIpHelper.detectFlagFast(newIp, cur.name, updatedRaw))
                    servers[targetIdx] = updatedNode
                    LocalSettings.saveServers(context, servers)
                    showSavedPill("Use $newIp -> ${cur.name}")
                    if (isConnected && selectedServerId == cur.id) TunnelVpnService.start(context, updatedRaw, bypassDomestic)
                }
            },
            onApplyCleanIpToServerId = { targetId, newIp, newPort ->
                val targetIdx = servers.indexOfFirst { it.id == targetId }
                if (targetIdx != -1 && !servers[targetIdx].isVipLocked) {
                    val cur = servers[targetIdx]
                    val p = ConfigParser.parse(cur.rawConfig)?.also { ConfigParser.restoreAdvancedFields(it) }
                    val isFx = p?.protocol?.lowercase() in listOf("firefoxvpn", "fxvpn", "ffvpn")
                    val updatedRaw = when {
                        p != null && isFx -> {
                            com.example.vpnclient.core.FirefoxVpnEngine.applyPinnedIpHot(context, newIp)
                            p.copy(host = newIp).toRawConfig().ifBlank { cur.rawConfig }
                        }
                        p != null -> {
                            val isAetherFamily = p.protocol.lowercase() in listOf("aether", "gool", "tor-only", "aether-tor", "warp-tor", "masque", "masque-h2", "masque-http2", "warp-masque", "warp-psiphon", "psiphon", "cfon", "oblivion")
                            if (isAetherFamily) {
                                val nextIpVer = if (newIp.contains(":")) "IPv6" else if (p.aetherIpVersion.equals("IPv6", true)) "IPv4" else p.aetherIpVersion.ifBlank { "IPv4" }
                                p.copy(server = newIp, port = newPort, aetherIpVersion = nextIpVer, host = nextIpVer).toRawConfig().ifBlank { cur.rawConfig }
                            } else {
                                val keepSni = p.sni.ifBlank { if (!p.server.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$")) && !p.server.contains(":")) p.server else "" }
                                val keepHost = p.host.ifBlank { if (!p.server.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$")) && !p.server.contains(":")) p.server else "" }
                                p.copy(server = newIp, port = newPort, sni = keepSni, host = keepHost).toRawConfig().ifBlank { cur.rawConfig }
                            }
                        }
                        else -> cur.rawConfig
                    }
                    val updatedNode = if (isFx) cur.copy(rawConfig = updatedRaw)
                    else cur.copy(address = newIp, port = newPort, rawConfig = updatedRaw, countryFlag = GeoIpHelper.detectFlagFast(newIp, cur.name, updatedRaw))
                    servers[targetIdx] = updatedNode
                    selectedServerId = cur.id
                    LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, cur.id)
                    LocalSettings.saveServers(context, servers)
                    showSavedPill("Use $newIp -> ${cur.name}")
                    if (isConnected && selectedServerId == cur.id) TunnelVpnService.start(context, updatedRaw, bypassDomestic)
                }
            },
            onApplyDnsToSelected = { newResolvers ->
                val idx = servers.indexOfFirst { it.id == selectedServerId }
                if (idx != -1 && !servers[idx].isVipLocked) {
                    val cur = servers[idx]
                    val p = ConfigParser.parse(cur.rawConfig)?.also { ConfigParser.restoreAdvancedFields(it) }
                    if (p != null) {
                        val updatedRaw = p.copy(host = newResolvers).toRawConfig().ifBlank { cur.rawConfig }
                        servers[idx] = cur.copy(rawConfig = updatedRaw)
                        LocalSettings.saveServers(context, servers.toList())
                        showSavedPill("Applied DNS Resolvers")
                        if (isConnected) TunnelVpnService.start(context, updatedRaw, bypassDomestic)
                    }
                }
            },
            onOpenSniScanner = { showSniScannerDialog = true },
            onDismiss = { showScannerSuiteDialog = false }
        )
    }
    if (showSniScannerDialog) {
        val curActiveSrv = servers.find { it.id == selectedServerId } ?: servers.firstOrNull()
        DedicatedSniScannerDialog(
            activeServer = curActiveSrv,
            onApplySniToSelected = { newSni ->
                val idx = servers.indexOfFirst { it.id == selectedServerId }
                if (idx != -1 && !servers[idx].isVipLocked) {
                    val cur = servers[idx]
                    val updatedRaw = KpcConfigEditSynchronizer.syncUriWithEditedFields(
                        originalUri = cur.rawConfig,
                        newSni = newSni
                    )
                    servers[idx] = cur.copy(rawConfig = updatedRaw)
                    LocalSettings.saveServers(context, servers)
                    showSavedPill("SNI -> $newSni")
                    if (isConnected) TunnelVpnService.start(context, updatedRaw, bypassDomestic)
                }
            },
            onDismiss = { showSniScannerDialog = false }
        )
    }
    if (showWifiShareDialog) {
        WifiShareConfigDialog(onDismiss = { showWifiShareDialog = false })
    }
    if (showExtraServicesHubDialog) {
        ExtraFreeVpnHubDialog(
            initialTab = extraServicesInitialTab,
            onImportNode = { newNode, connectNow ->
                kpcServerFilterMode = 0
                val existingIdx = servers.indexOfFirst {
                    it.id == newNode.id ||
                        it.rawConfig == newNode.rawConfig ||
                        (it.protocol.equals("FIREFOXVPN", true) &&
                            newNode.protocol.equals("FIREFOXVPN", true) &&
                            it.address.equals(newNode.address, true) &&
                            it.port == newNode.port)
                }
                val targetNode = if (existingIdx >= 0) {
                    val merged = newNode.copy(id = servers[existingIdx].id)
                    servers[existingIdx] = merged
                    merged
                } else {
                    val uniqueNode = if (servers.any { it.id == newNode.id }) {
                        newNode.copy(id = "${newNode.id}_${java.util.UUID.randomUUID().toString().take(6)}")
                    } else newNode
                    servers.add(uniqueNode)
                    uniqueNode
                }
                selectedServerId = targetNode.id
                LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, targetNode.id)
                com.example.vpnclient.core.KpcShortcutHelper.rememberServerType(context, targetNode)
                LocalSettings.saveServers(context, servers)
                if (connectNow) {
                    val prep = VpnService.prepare(context)
                    if (prep != null) vpnPermissionLauncher.launch(prep)
                    else {
                        isConnected = true
                        TunnelVpnService.start(context, targetNode.rawConfig, bypassDomestic)
                    }
                }
            },
            onDismiss = { showExtraServicesHubDialog = false }
        )
    }
    if (showFirefoxVpnDialog) {
        FirefoxVpnDialog(
            onApplyPinnedIpToConfigs = { newFastlyIp ->
                var changed = 0
                for (i in servers.indices) {
                    val s = servers[i]
                    if (s.protocol.equals("FIREFOXVPN", true) || s.rawConfig.startsWith("firefoxvpn://", true)) {
                        val p = ConfigParser.parse(s.rawConfig)
                        if (p != null) {
                            val newRaw = p.copy(host = newFastlyIp).toRawConfig().ifBlank { s.rawConfig }
                            servers[i] = s.copy(rawConfig = newRaw)
                            changed++
                        }
                    }
                }
                if (changed > 0) LocalSettings.saveServers(context, servers)
            },
            onImportNode = { newNode, connectNow ->
                kpcServerFilterMode = 0
                val existingIdx = servers.indexOfFirst {
                    it.id == newNode.id ||
                        it.rawConfig == newNode.rawConfig ||
                        (it.protocol.equals("FIREFOXVPN", true) &&
                            newNode.protocol.equals("FIREFOXVPN", true) &&
                            it.address.equals(newNode.address, true) &&
                            it.port == newNode.port)
                }
                val targetNode = if (existingIdx >= 0) {
                    val merged = newNode.copy(id = servers[existingIdx].id)
                    servers[existingIdx] = merged
                    merged
                } else {
                    val uniqueNode = if (servers.any { it.id == newNode.id }) {
                        newNode.copy(id = "${newNode.id}_${java.util.UUID.randomUUID().toString().take(6)}")
                    } else newNode
                    servers.add(uniqueNode)
                    uniqueNode
                }
                selectedServerId = targetNode.id
                LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, targetNode.id)
                com.example.vpnclient.core.KpcShortcutHelper.rememberServerType(context, targetNode)
                LocalSettings.saveServers(context, servers)
                if (connectNow) {
                    val prep = VpnService.prepare(context)
                    if (prep != null) vpnPermissionLauncher.launch(prep)
                    else {
                        isConnected = true
                        TunnelVpnService.start(context, targetNode.rawConfig, bypassDomestic)
                    }
                }
            },
            onDismiss = { showFirefoxVpnDialog = false }
        )
    }
    if (showFreeConfigFinderDialog) {
        FreeConfigFinderDialog(
            onImportNode = { newNode, connectNow ->
                kpcServerFilterMode = 0
                val existingIdx = servers.indexOfFirst {
                    it.id == newNode.id ||
                        it.rawConfig == newNode.rawConfig ||
                        (it.protocol.equals("FIREFOXVPN", true) &&
                            newNode.protocol.equals("FIREFOXVPN", true) &&
                            it.address.equals(newNode.address, true) &&
                            it.port == newNode.port)
                }
                val targetNode = if (existingIdx >= 0) {
                    val merged = newNode.copy(id = servers[existingIdx].id)
                    servers[existingIdx] = merged
                    merged
                } else {
                    val uniqueNode = if (servers.any { it.id == newNode.id }) {
                        newNode.copy(id = "${newNode.id}_${java.util.UUID.randomUUID().toString().take(6)}")
                    } else newNode
                    servers.add(uniqueNode)
                    uniqueNode
                }
                selectedServerId = targetNode.id
                LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, targetNode.id)
                com.example.vpnclient.core.KpcShortcutHelper.rememberServerType(context, targetNode)
                LocalSettings.saveServers(context, servers)
                if (connectNow) {
                    val prep = VpnService.prepare(context)
                    if (prep != null) vpnPermissionLauncher.launch(prep)
                    else {
                        isConnected = true
                        TunnelVpnService.start(context, targetNode.rawConfig, bypassDomestic)
                    }
                }
            },
            onDismiss = { showFreeConfigFinderDialog = false }
        )
    }
    if (showGpsSpoofDialog) {
        GpsSpoofConfigDialog(onDismiss = { showGpsSpoofDialog = false })
    }
    if (showVpsDeployDialog) {
        VpsAutoDeployDialog(
            onConfigDeployed = { newUri -> importSingleConfig(newUri) },
            onDismiss = { showVpsDeployDialog = false }
        )
    }
    if (showGeoTrafficDialog) {
        GeoAndTrafficDialog(
            servers = servers.toList(),
            onDismiss = { showGeoTrafficDialog = false }
        )
    }
    if (showAboutKeepConnectDialog) {
        KpcAboutProDialog(onDismiss = { showAboutKeepConnectDialog = false })
    }

  if (showVipManageDialog) {
    com.example.vpnclient.core.VipSourceSettingsDialog(
      initialProtoKey = vipManageInitialProto,
      initialErrorMessage = com.example.vpnclient.core.VipConfigVault.lastFetchError,
      onDismiss = { showVipManageDialog = false },
      onNodesFetched = { nodes, msg ->
        showVipManageDialog = false
        kpcServerFilterMode = 0
        nodes.forEach { vipNode ->
          if (servers.none { it.rawConfig == vipNode.rawConfig }) {
            servers.add(vipNode)
          }
        }
        val targetNode = nodes.first()
        val selId = servers.firstOrNull { it.rawConfig == targetNode.rawConfig }?.id ?: targetNode.id
        selectedServerId = selId
        LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, selId)
        LocalSettings.saveServers(context, servers)
        coroutineScope.launch { drawerState.close() }
        KpcToast.makeText(context, msg, Toast.LENGTH_SHORT).show()
      }
    )
  }
    if (showAppFilterDialog) {
        AppFilterDialog(
            strings = strings,
            onDismiss = { showAppFilterDialog = false }
        )
    }

    if (showRoutingSettingDialog) {
        RoutingSettingsDialog(
            onDismiss = { showRoutingSettingDialog = false },
            onSaved = {
                showRoutingSettingDialog = false
                if (isConnected) {
                    val active = servers.find { it.id == selectedServerId } ?: servers.firstOrNull()
                    if (active != null) {
                        TunnelVpnService.start(context, active.rawConfig, bypassDomestic)
                    }
                }
                com.example.vpnclient.core.KpcToast.makeText(context, strings["toast_saved"], Toast.LENGTH_SHORT).show()
            }
        )
    }

    if (showSubscriptionDialog) {
        SubscriptionSettingDialog(
            onDismiss = { showSubscriptionDialog = false },
            onConfigsImported = { importedNodes ->
                importedNodes.forEach { node ->
                    if (servers.none { it.rawConfig == node.rawConfig }) {
                        servers.add(node)
                    }
                }
                if (selectedServerId.isEmpty() && servers.isNotEmpty()) {
                    selectedServerId = servers.first().id
                    LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, selectedServerId)
                }
                LocalSettings.saveServers(context, servers)
            }
        )
    }

    serverToEdit?.let { targetServer ->
        if (targetServer.isVipLocked && !isCreatingNewServer) { serverToEdit = null; return@let }
        CustomConfigEditorDialog(
            initialServer = targetServer,
            isCreatingNew = isCreatingNewServer,
            onDismiss = { serverToEdit = null },
            onSave = { updatedNode ->
                val existingIdx = servers.indexOfFirst { it.id == updatedNode.id }
                val prevNode = if (existingIdx >= 0) servers[existingIdx] else null
                val prevAddr = prevNode?.address ?: ""
                val ipChanged = prevAddr.isNotBlank() && !prevAddr.equals(updatedNode.address, ignoreCase = true)
                val endpointOrConfigChanged = prevNode != null && (prevNode.rawConfig != updatedNode.rawConfig || prevNode.address != updatedNode.address || prevNode.port != updatedNode.port)
                val savedNode = if (endpointOrConfigChanged) updatedNode.copy(pingMs = 0) else updatedNode
                if (existingIdx >= 0) {
                    servers[existingIdx] = savedNode
                } else {
                    servers.add(savedNode)
                }
                selectedServerId = savedNode.id
                LocalSettings.setString(context, LocalSettings.KEY_SELECTED_SERVER_ID, savedNode.id)
                LocalSettings.saveServers(context, servers)
                serverToEdit = null
                coroutineScope.launch(Dispatchers.IO) {
                    val liveFlag = GeoIpHelper.resolveCountryFlag(
                        host = updatedNode.address,
                        remarks = updatedNode.name,
                        rawConfig = updatedNode.rawConfig,
                        port = updatedNode.port,
                        forceOnline = ipChanged
                    )
                    if (liveFlag != GeoIpHelper.GLOBE_EMOJI) {
                        GeoIpHelper.markServerResolvedEndpoint(updatedNode.id, updatedNode.address, updatedNode.port)
                        withContext(Dispatchers.Main) {
                            val j = servers.indexOfFirst { it.id == updatedNode.id }
                            if (j != -1) {
                                servers[j] = servers[j].copy(countryFlag = liveFlag)
                                LocalSettings.saveServers(context, servers)
                            }
                        }
                    }
                }
                if (isConnected) {
                    TunnelVpnService.start(context, updatedNode.rawConfig, bypassDomestic)
                }
                KpcToast.makeText(context, strings["toast_saved"] ?: "Saved ✓", Toast.LENGTH_SHORT).show()
            }
        )
    }

  if (showFirstLaunchThemePicker) {
    FirstLaunchThemePickerOverlay(
      currentThemeMode = currentThemeMode,
      isFa = isFa,
      onSelectPreview = { picked ->
        currentThemeMode = picked
        LocalSettings.setString(context, LocalSettings.KEY_THEME_MODE, picked.name)
      },
      onConfirm = { picked ->
        currentThemeMode = picked
        LocalSettings.setString(context, LocalSettings.KEY_THEME_MODE, picked.name)
        LocalSettings.setBoolean(context, "onboarding_theme_selected", true)
        TunnelVpnService.refreshNotification(context)
        showFirstLaunchThemePicker = false
      }
    )
  }
}

@Composable
fun KpcAboutProDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val isFa = AppTheme.isFa
    var showPrivacyDialog by remember { mutableStateOf(false) }

    fun openExternalUrl(url: String) {
        try {
            val intent = android.content.Intent(android.content.Intent.ACTION_VIEW, Uri.parse(url)).apply {
                addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        } catch (_: Throwable) {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("URL", url))
            KpcToast.makeText(context, if (isFa) "لینک کپی شد ✓" else "Link copied ✓", Toast.LENGTH_SHORT).show()
        }
    }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        KpcSculptedBackdrop {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                KpcSculptedHeaderCard(
                    title = if (isFa) "درباره KeepConnect" else "About KeepConnect",
                    subtitle = if (isFa) "نسخه برنامه و منابع رسمی" else "Version & Official Resources",
                    icon = Icons.Rounded.VerifiedUser,
                    colorStart = Color(0xFF14B8A6),
                    colorEnd = Color(0xFF059669),
                    onDismiss = onDismiss
                )
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Settings3DCard(accent = Color(0xFF06B6D4)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column {
                                Text(
                                    text = if (isFa) "نام و نسخه برنامه" else "App Name & Build",
                                    color = S3D.textMuted,
                                    fontSize = 10.5.sp
                                )
                                Text(
                                    text = "KeepConnect Pro",
                                    color = S3D.textPrimary,
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.Black
                                )
                            }
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(9.dp))
                                    .background(S3D.cyan.copy(alpha = 0.16f))
                                    .border(0.85.dp, S3D.cyan.copy(alpha = 0.5f), RoundedCornerShape(9.dp))
                                    .padding(horizontal = 10.dp, vertical = 5.dp)
                            ) {
                                Text(
                                    text = com.example.vpnclient.core.CoreUpdaterManager.getAppVersionName(context),
                                    color = S3D.cyan,
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.ExtraBold,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }

                    val aboutItems = listOf(
                        Triple("feedback", if (isFa) "ارسال بازخورد (Feedback)" else "Feedback", BuildConfig.KPC_SUPPORT_URL) to Triple(Icons.Default.Feedback, Color(0xFF06B6D4), Color(0xFF0284C7)),
                        Triple("source", if (isFa) "سورس کد (Source Code)" else "Source Code", "https://github.com/KeepC-Pro/KeepConnect-Pro") to Triple(Icons.Default.Code, Color(0xFF14B8A6), Color(0xFF0F766E)),
                        Triple("privacy", if (isFa) "حریم خصوصی (Privacy Policy)" else "Privacy Policy", if (isFa) "بدون لاگ • ذخیره‌سازی محلی • VpnService" else "Zero-Logs • Local Storage • VpnService") to Triple(Icons.Default.PrivacyTip, Color(0xFF10B981), Color(0xFF059669)),
                        Triple("github", if (isFa) "گیت‌هاب (GitHub)" else "GitHub", "https://github.com/KeepC-Pro/KeepConnect-Pro") to Triple(Icons.Default.Hub, Color(0xFF6366F1), Color(0xFF4F46E5))
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        aboutItems.forEach { (meta, iconInfo) ->
                            val (itemKey, title, subtitle) = meta
                            val (iconVec, cStart, cEnd) = iconInfo
                            KpcSculptedActionRow(
                                icon = iconVec,
                                colorStart = cStart,
                                colorEnd = cEnd,
                                title = title,
                                subtitle = subtitle,
                                isMonoSubtitle = itemKey != "privacy"
                            ) {
                                if (itemKey == "privacy") {
                                    showPrivacyDialog = true
                                } else {
                                    openExternalUrl(subtitle)
                                }
                            }
                        }
                    }
                }
                KpcSculptedPrimaryButton(
                    label = if (isFa) "بستن" else "Close",
                    icon = Icons.Rounded.Check,
                    colorStart = Color(0xFF14B8A6),
                    colorEnd = Color(0xFF059669),
                    modifier = Modifier.fillMaxWidth(),
                    onClick = onDismiss
                )
            }
        }
    }

    if (showPrivacyDialog) {
        val policyText = if (isFa) {
            """
            سیاست حریم خصوصی KeepConnect Pro

            ۱. عدم جمع‌آوری اطلاعات (Zero Logs)
            برنامه KeepConnect Pro هیچ‌گونه اطلاعات شخصی، تاریخچه مرور وب، محتوای ترافیک، درخواست‌های DNS یا آدرس IP شما را جمع‌آوری، ذخیره، تحلیل یا به هیچ سرویس تبلیغاتی و شخص ثالث ارسال نمی‌کند.

            ۲. ذخیره‌سازی کاملاً محلی
            تمامی کانفیگ‌ها، لینک‌های اشتراک (Subscription)، قوانین مسیریابی و تنظیمات برنامه منحصراً روی حافظه دستگاه شما نگهداری می‌شوند. کانفیگ‌های قفل‌شده نیز به‌صورت محلی با استاندارد AES-256-GCM رمزنگاری می‌شوند.

            ۳. مجوز VpnService اندروید
            دسترسی VpnService صرفاً برای ایجاد رابط شبکه محلی (TUN) و هدایت امن ترافیک شبکه به سرور انتخابی یا پروکسی محلی شما استفاده می‌شود.

            ۴. دسترسی‌های اختیاری دستگاه
            • دوربین (Camera): فقط هنگام اسکن بارکد QR به‌صورت کاملاً آفلاین استفاده می‌شود و هیچ تصویری ذخیره یا آپلود نمی‌شود.
            • اعلان‌ها (Notifications): فقط برای نمایش وضعیت زنده تونل VPN و اطلاعیه‌های سرویس استفاده می‌شود.

            ۵. سرورهای شخص ثالث
            هنگام اتصال به هر سرور یا سابسکریپشن، پردازش ترافیک شما تابع سیاست‌های حریم خصوصی اپراتور همان سرور است و مسئولیت انتخاب سرور بر عهده کاربر است.
            """.trimIndent()
        } else {
            """
            KeepConnect Pro — Privacy Policy

            1. No Personal Data Collection (Zero Logs)
            KeepConnect Pro does NOT collect, log, sell, or transmit any personal information, browsing history, traffic payload, DNS queries, or IP addresses. The app contains no third-party analytics or advertising SDKs.

            2. Local-Only Storage
            All proxy/VPN configurations, subscription URLs, routing rules, and preferences are stored exclusively on your device. Protected configs are encrypted locally using AES-256-GCM.

            3. Android VpnService Usage
            The Android VpnService permission is used solely to create a local TUN interface and securely route your device traffic to the user-configured remote server or local tunnel engine.

            4. Device Permissions
            • Camera (Optional): Used strictly on-device to scan QR codes; no photos or video frames are stored or uploaded.
            • Notifications: Used to display live foreground tunnel status and service announcements.

            5. Third-Party Servers
            When you connect to servers or subscriptions you added, network traffic is handled by that server operator under their own policies. Users are responsible for the servers they choose to use.
            """.trimIndent()
        }
        KpcSculptedPopupDialog(
            onDismiss = { showPrivacyDialog = false },
            accent = Color(0xFF10B981),
            title = if (isFa) "حریم خصوصی (Privacy Policy)" else "Privacy Policy",
            subtitle = if (isFa) "بدون لاگ • کاملاً محلی" else "Zero-Logs • Local-Only",
            icon = Icons.Default.PrivacyTip,
            colorStart = Color(0xFF10B981),
            colorEnd = Color(0xFF059669)
        ) {
            KpcSculptedWell(
                accent = Color(0xFF10B981),
                modifier = Modifier.heightIn(max = 360.dp)
            ) {
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    Text(
                        text = policyText,
                        color = S3D.textPrimary,
                        fontSize = 11.5.sp,
                        lineHeight = 17.5.sp
                    )
                }
            }
            KpcSculptedPrimaryButton(
                label = if (isFa) "متوجه شدم" else "Got It",
                icon = Icons.Rounded.Check,
                colorStart = Color(0xFF10B981),
                colorEnd = Color(0xFF059669),
                modifier = Modifier.fillMaxWidth(),
                onClick = { showPrivacyDialog = false }
            )
        }
    }
}

@Composable
fun FirstLaunchThemePickerOverlay(
  currentThemeMode: ThemeMode,
  isFa: Boolean,
  onSelectPreview: (ThemeMode) -> Unit,
  onConfirm: (ThemeMode) -> Unit
) {
  var chosenMode by remember {
    mutableStateOf(
      when (currentThemeMode) {
        ThemeMode.KEEP_THEME -> ThemeMode.KEEP_THEME
        ThemeMode.DARK -> ThemeMode.DARK
        else -> ThemeMode.LIGHT
      }
    )
  }
  val isLightUi = AppTheme.isLight

  Dialog(
    onDismissRequest = {},
    properties = DialogProperties(
      dismissOnBackPress = false,
      dismissOnClickOutside = false,
      usePlatformDefaultWidth = false
    )
  ) {
    Surface(
      modifier = Modifier
        .fillMaxWidth()
        .padding(horizontal = 20.dp),
      shape = RoundedCornerShape(18.dp),
      color = AppTheme.SurfaceCard,
      border = androidx.compose.foundation.BorderStroke(1.dp, AppTheme.BorderSubtle),
      shadowElevation = 14.dp
    ) {
      Column(
        modifier = Modifier
          .fillMaxWidth()
          .padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(14.dp)
      ) {
        Kpc3DWordmark(sizeSp = 22f, alignLeft = false)

        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
          Text(
            text = if (isFa) "انتخاب پوسته برنامه" else "Choose Your Theme",
            color = AppTheme.GrayLight,
            fontSize = 16.sp,
            fontWeight = FontWeight.ExtraBold
          )
          Text(
            text = if (isFa) "هر زمان می‌توانید آن را در تنظیمات تغییر دهید" else "Select Light or Dark — changeable anytime in Settings",
            color = AppTheme.GrayMuted,
            fontSize = 11.sp,
            textAlign = TextAlign.Center
          )
        }

        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
          // Light Theme Preview Card
          val lightSelected = chosenMode == ThemeMode.LIGHT
          Surface(
            color = Color(0xFFF5F5F5),
            shape = RoundedCornerShape(14.dp),
            border = androidx.compose.foundation.BorderStroke(
              width = if (lightSelected) 2.dp else 1.dp,
              color = if (lightSelected) Color(0xFF1B4D3E) else Color(0xFFB2BEB5)
            ),
            modifier = Modifier
              .weight(1f)
              .clickable {
                chosenMode = ThemeMode.LIGHT
                onSelectPreview(ThemeMode.LIGHT)
              }
          ) {
            Column(
              modifier = Modifier.padding(12.dp),
              horizontalAlignment = Alignment.CenterHorizontally,
              verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
              // Mini Light UI Mockup
              Column(
                modifier = Modifier
                  .fillMaxWidth()
                  .clip(RoundedCornerShape(8.dp))
                  .background(Color(0xFFFFFFFF))
                  .border(0.8.dp, Color(0xFFB2BEB5), RoundedCornerShape(8.dp))
                  .padding(8.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp)
              ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                  Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(Color(0xFF1B4D3E)))
                  Box(modifier = Modifier.height(5.dp).weight(1f).clip(RoundedCornerShape(3.dp)).background(Color(0xFFB2BEB5)))
                }
                Box(modifier = Modifier.height(4.dp).fillMaxWidth(0.65f).clip(RoundedCornerShape(3.dp)).background(Color(0xFF696969).copy(alpha = 0.45f)))
              }
              Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                Icon(Icons.Default.LightMode, contentDescription = "Light", tint = Color(0xFF1B4D3E), modifier = Modifier.size(16.dp))
                Text(
                  text = if (isFa) "روشن (Light)" else "Light",
                  color = Color(0xFF1F2421),
                  fontSize = 13.sp,
                  fontWeight = FontWeight.ExtraBold
                )
              }
              Text(
                text = "White Smoke",
                color = Color(0xFF696969),
                fontSize = 9.5.sp,
                fontFamily = FontFamily.Monospace
              )
            }
          }

          // Dark Theme Preview Card
          val darkSelected = chosenMode == ThemeMode.DARK
          Surface(
            color = Color(0xFF010B13),
            shape = RoundedCornerShape(14.dp),
            border = androidx.compose.foundation.BorderStroke(
              width = if (darkSelected) 2.dp else 1.dp,
              color = if (darkSelected) Color(0xFF2DD4BF) else Color(0xFF1E2D4A)
            ),
            modifier = Modifier
              .weight(1f)
              .clickable {
                chosenMode = ThemeMode.DARK
                onSelectPreview(ThemeMode.DARK)
              }
          ) {
            Column(
              modifier = Modifier.padding(12.dp),
              horizontalAlignment = Alignment.CenterHorizontally,
              verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
              // Mini Dark UI Mockup
              Column(
                modifier = Modifier
                  .fillMaxWidth()
                  .clip(RoundedCornerShape(8.dp))
                  .background(Color(0xFF051421))
                  .border(0.8.dp, Color(0xFF1E2D4A), RoundedCornerShape(8.dp))
                  .padding(8.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp)
              ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                  Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(Color(0xFF2DD4BF)))
                  Box(modifier = Modifier.height(5.dp).weight(1f).clip(RoundedCornerShape(3.dp)).background(Color(0xFF334155)))
                }
                Box(modifier = Modifier.height(4.dp).fillMaxWidth(0.65f).clip(RoundedCornerShape(3.dp)).background(Color(0xFF64748B).copy(alpha = 0.55f)))
              }
              Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                Icon(Icons.Default.DarkMode, contentDescription = "Dark", tint = Color(0xFF2DD4BF), modifier = Modifier.size(16.dp))
                Text(
                  text = if (isFa) "تاریک (Dark)" else "Dark",
                  color = Color(0xFFF8F8FF),
                  fontSize = 13.sp,
                  fontWeight = FontWeight.ExtraBold
                )
              }
              Text(
                text = "Obsidian",
                color = Color(0xFF94A3B8),
                fontSize = 9.5.sp,
                fontFamily = FontFamily.Monospace
              )
            }
          }
        }

        // Flagship KeepTheme 3D Sacred Preview Card
        val keepSelected = chosenMode == ThemeMode.KEEP_THEME
        Surface(
          color = KeepThemePalette.NebulaMidnight,
          shape = RoundedCornerShape(15.dp),
          border = androidx.compose.foundation.BorderStroke(
            width = if (keepSelected) 2.dp else 1.dp,
            brush = Brush.horizontalGradient(
              listOf(KeepThemePalette.SacredGold, KeepThemePalette.AuroraCyan, KeepThemePalette.RoyalAmethyst)
            )
          ),
          shadowElevation = if (keepSelected) 12.dp else 4.dp,
          modifier = Modifier
            .fillMaxWidth()
            .clickable {
              chosenMode = ThemeMode.KEEP_THEME
              onSelectPreview(ThemeMode.KEEP_THEME)
            }
        ) {
          Row(
            modifier = Modifier
              .fillMaxWidth()
              .background(Brush.horizontalGradient(listOf(KeepThemePalette.CardSelectedTop, KeepThemePalette.CardBottom)))
              .padding(horizontal = 13.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(11.dp)
          ) {
            KeepThemeFlowerMedallionMini(modifier = Modifier.size(40.dp))
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
              Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                  text = if (isFa) "پوسته گل حیات" else "Sacred Aurora",
                  color = KeepThemePalette.SacredGoldSoft,
                  fontSize = 14.sp,
                  fontWeight = FontWeight.Black
                )
                Surface(
                  color = KeepThemePalette.SacredGold.copy(alpha = 0.2f),
                  shape = RoundedCornerShape(5.dp),
                  border = androidx.compose.foundation.BorderStroke(0.7.dp, KeepThemePalette.SacredGold)
                ) {
                  Text(
                    text = if (isFa) "اختصاصی" else "PRO",
                    color = KeepThemePalette.SacredGold,
                    fontSize = 8.sp,
                    fontWeight = FontWeight.Black,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.5.dp)
                  )
                }
              }
              Text(
                text = if (isFa) "تم اختصاصی با هندسه زنده گل حیات (Flower of Life)" else "Signature Sacred Flower of Life Aurora Theme",
                color = KeepThemePalette.LavenderMuted,
                fontSize = 9.8.sp
              )
            }
          }
        }

        Button(
          onClick = { onConfirm(chosenMode) },
          colors = ButtonDefaults.buttonColors(
            containerColor = if (chosenMode == ThemeMode.KEEP_THEME) KeepThemePalette.RoyalViolet else Color(0xFF1B4D3E)
          ),
          shape = RoundedCornerShape(10.dp),
          modifier = Modifier
            .fillMaxWidth()
            .height(44.dp)
        ) {
          Text(
            text = if (isFa) "تایید و ورود به برنامه" else "Continue",
            color = Color(0xFFF8F8FF),
            fontSize = 13.sp,
            fontWeight = FontWeight.ExtraBold
          )
        }
      }
    }
  }
}
@Composable
fun KpcGraphicTitle(showBrandText: Boolean = true) {
    val smokeCycle = if (showBrandText && KpcToast.isAppVisible) {
        val infiniteTransition = rememberInfiniteTransition(label = "GreenChimneySmoke")
        val s by infiniteTransition.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 2200, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "smokeCycle"
        )
        s
    } else 0f

    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier.size(48.dp)
    ) {
        Image(
            painter = painterResource(id = if (AppTheme.isLight) R.drawable.ic_kpc_tunnel_logo_light else R.drawable.ic_kpc_tunnel_logo),
            contentDescription = "KpC Logo",
            modifier = Modifier.fillMaxSize()
        )

        if (showBrandText) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val w = size.width
                val h = size.height

                val smokeGreenBright = Color(0xFF2DD4BF)
                val smokeGreenMid = Color(0xFF14B8A6)
                val smokeGreenSoft = Color(0xFF99F6E4)
                val chimneyGreen = Color(0xFF14B8A6)
                val chimneyDark = Color(0xFF024F4D)

                val chimneyX = w * 0.61f
                val chimneyY = h * 0.27f

                drawRoundRect(
                    brush = Brush.verticalGradient(
                        colors = listOf(chimneyGreen, chimneyDark)
                    ),
                    topLeft = Offset(chimneyX - w * 0.028f, chimneyY),
                    size = Size(w * 0.056f, h * 0.07f),
                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(1.2.dp.toPx(), 1.2.dp.toPx())
                )
                drawRoundRect(
                    color = smokeGreenBright,
                    topLeft = Offset(chimneyX - w * 0.034f, chimneyY - h * 0.012f),
                    size = Size(w * 0.068f, h * 0.018f),
                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(1.dp.toPx(), 1.dp.toPx())
                )

                for (i in 0 until 8) {
                    val p = (smokeCycle + i / 8f) % 1f
                    val smokeY = (chimneyY - h * 0.02f) - (p * h * 0.22f)
                    val driftX = kotlin.math.sin((p * 6.8f) + i * 0.9f).toFloat() * (w * 0.045f * p)
                    val smokeX = chimneyX + driftX - (p * w * 0.03f)
                    val smokeRadius = 1.6.dp.toPx() + p * 4.4.dp.toPx()
                    val smokeAlpha = ((1f - p) * (0.85f - p * 0.30f)).coerceIn(0f, 1f)

                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(
                                smokeGreenSoft.copy(alpha = smokeAlpha),
                                smokeGreenBright.copy(alpha = smokeAlpha * 0.78f),
                                smokeGreenMid.copy(alpha = smokeAlpha * 0.42f),
                                Color.Transparent
                            ),
                            center = Offset(smokeX, smokeY),
                            radius = smokeRadius
                        ),
                        radius = smokeRadius,
                        center = Offset(smokeX, smokeY)
                    )
                }

                for (j in 0 until 4) {
                    val p = (smokeCycle + 0.12f + j / 4f) % 1f
                    val smokeY = (chimneyY - h * 0.025f) - (p * h * 0.19f)
                    val driftX = kotlin.math.cos((p * 6.2f) + j * 1.2f).toFloat() * (w * 0.035f * p)
                    val smokeX = chimneyX + w * 0.01f + driftX - (p * w * 0.015f)
                    val smokeRadius = 1.3.dp.toPx() + p * 3.4.dp.toPx()
                    val smokeAlpha = ((1f - p) * 0.60f).coerceIn(0f, 1f)

                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(
                                smokeGreenBright.copy(alpha = smokeAlpha),
                                smokeGreenMid.copy(alpha = smokeAlpha * 0.38f),
                                Color.Transparent
                            ),
                            center = Offset(smokeX, smokeY),
                            radius = smokeRadius
                        ),
                        radius = smokeRadius,
                        center = Offset(smokeX, smokeY)
                    )
                }
            }
        }
    }
}
@Composable
fun CyberGraphicalConnectDeck(
  isConnected: Boolean,
  onToggleConnect: () -> Unit,
  modifier: Modifier = Modifier
) {
  val isLight = AppTheme.isLight
  val isKeepT = AppTheme.isKeepTheme
  val glowPulse: Float
  val orbitAngle: Float
  val radarWave: Float
  val statusLedBlink: Float
  if (KpcToast.isAppVisible) {
    val infiniteTransition = rememberInfiniteTransition(label = "UnifiedConnectDeck")
    val gp by infiniteTransition.animateFloat(
      initialValue = 0.72f,
      targetValue = 1.15f,
      animationSpec = infiniteRepeatable(
        animation = tween(
          durationMillis = if (isConnected) 900 else 1600,
          easing = FastOutSlowInEasing
        ),
        repeatMode = RepeatMode.Reverse
      ),
      label = "glowPulse"
    )
    val oa by infiniteTransition.animateFloat(
      initialValue = 0f,
      targetValue = 360f,
      animationSpec = infiniteRepeatable(
        animation = tween(
          durationMillis = if (isConnected) 7200 else 11000,
          easing = LinearEasing
        ),
        repeatMode = RepeatMode.Restart
      ),
      label = "orbitAngle"
    )
    val rw by infiniteTransition.animateFloat(
      initialValue = 0f,
      targetValue = 1f,
      animationSpec = infiniteRepeatable(
        animation = tween(durationMillis = 1900, easing = FastOutSlowInEasing),
        repeatMode = RepeatMode.Restart
      ),
      label = "radarWave"
    )
    val slb by infiniteTransition.animateFloat(
      initialValue = 0.15f,
      targetValue = 1.0f,
      animationSpec = infiniteRepeatable(
        animation = tween(durationMillis = 520, easing = FastOutSlowInEasing),
        repeatMode = RepeatMode.Reverse
      ),
      label = "statusLedBlink"
    )
    glowPulse = gp; orbitAngle = oa; radarWave = rw; statusLedBlink = slb
  } else {
    glowPulse = 0.9f; orbitAngle = 0f; radarWave = 0f; statusLedBlink = 0.85f
  }
  val primaryEdge = when {
    isKeepT -> if (isConnected) Color(0xFF34D399) else KeepThemePalette.SacredGold
    isLight -> if (isConnected) Color(0xFF047857) else Color(0xFF025352)
    else -> if (isConnected) Color(0xFF10B981) else Color(0xFF0F766E)
  }
  val secondaryAccent = when {
    isKeepT -> if (isConnected) KeepThemePalette.AuroraCyan else KeepThemePalette.RoyalAmethyst
    isLight -> if (isConnected) Color(0xFF0E7490) else Color(0xFF475569)
    else -> if (isConnected) Color(0xFF22D3EE) else Color(0xFF2DD4BF)
  }
  val goldAccent = if (isLight) Color(0xFFD97706) else KeepThemePalette.SacredGold
  val brightHighlight = when {
    isKeepT -> KeepThemePalette.SacredGoldSoft
    isLight -> if (isConnected) Color(0xFF065F46) else Color(0xFF025352)
    else -> if (isConnected) Color(0xFFA7F3D0) else Color(0xFF99F6E4)
  }
  val deepShadowEdge = when {
    isKeepT -> KeepThemePalette.BorderAmethyst
    isLight -> Color(0xFFB2BEB5)
    else -> Color(0xFF132A36)
  }
  val surfaceTop = when {
    isKeepT -> if (isConnected) Color(0xFF1C1844) else Color(0xFF1B133D)
    isLight -> if (isConnected) Color(0xFFF0FDF8) else Color(0xFFFFFFFF)
    else -> if (isConnected) Color(0xFF072326) else Color(0xFF091B26)
  }
  val surfaceMid = when {
    isKeepT -> if (isConnected) Color(0xFF110E2D) else Color(0xFF110B28)
    isLight -> if (isConnected) Color(0xFFE6F7F0) else Color(0xFFF5F5F5)
    else -> if (isConnected) Color(0xFF04161A) else Color(0xFF05121B)
  }
  val surfaceBottom = when {
    isKeepT -> Color(0xFF070415)
    isLight -> if (isConnected) Color(0xFFD5EFE5) else Color(0xFFE7ECE9)
    else -> if (isConnected) Color(0xFF020B0F) else Color(0xFF02090F)
  }
  val unifiedOuterShape = RoundedCornerShape(if (isKeepT) 15.dp else 12.dp)
  val rightSquareShape = RoundedCornerShape(
    topStart = 0.dp,
    bottomStart = 0.dp,
    topEnd = if (isKeepT) 15.dp else 12.dp,
    bottomEnd = if (isKeepT) 15.dp else 12.dp
  )
  CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
    Box(
      modifier = modifier
        .fillMaxWidth()
        .height(68.dp)
        .shadow(
          elevation = if (isKeepT) 14.dp else if (isLight) 6.dp else 10.dp,
          shape = unifiedOuterShape,
          ambientColor = if (isKeepT) KeepThemePalette.RoyalAmethyst.copy(alpha = 0.7f) else if (isLight) Color(0x44696969) else primaryEdge.copy(alpha = 0.6f),
          spotColor = if (isKeepT) KeepThemePalette.SacredGold.copy(alpha = 0.65f) else if (isLight) Color(0x55696969) else primaryEdge
        )
        .clip(unifiedOuterShape)
        .background(if (isKeepT) KeepThemePalette.CardBottom else if (isLight) Color(0xFFF5F5F5) else Color(0xFF080C16))
        .then(
          if (isKeepT) Modifier.border(
            width = 1.15.dp,
            brush = Brush.horizontalGradient(
              listOf(
                KeepThemePalette.RoyalAmethyst.copy(alpha = 0.8f),
                KeepThemePalette.AuroraCyan.copy(alpha = 0.75f),
                KeepThemePalette.SacredGold.copy(alpha = 0.9f)
              )
            ),
            shape = unifiedOuterShape
          ) else Modifier
        )
    ) {
      Row(
        modifier = Modifier.fillMaxSize(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(0.dp)
      ) {
        com.example.vpnclient.core.KpcAttachedNotificationCard(
          modifier = Modifier
            .weight(1f)
            .fillMaxHeight(),
          isStandalone = false
        )
        Box(
          contentAlignment = Alignment.Center,
          modifier = Modifier
            .width(76.dp)
            .fillMaxHeight()
            .clip(rightSquareShape)
            .background(
              Brush.verticalGradient(
                colors = listOf(surfaceTop, surfaceMid, surfaceBottom)
              )
            )
            .clickable { onToggleConnect() }
        ) {
          Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height
            val coreCenter = Offset(w * 0.50f, h * 0.39f)
            val baseR = minOf(w, h) * 0.27f
            // Crisp vertical divider between notification card & Flower of Life deck
            drawLine(
              brush = Brush.verticalGradient(
                colors = if (isLight) listOf(
                  Color(0xFFB2BEB5),
                  primaryEdge.copy(alpha = 0.45f),
                  Color(0xFFB2BEB5)
                ) else listOf(
                  brightHighlight.copy(alpha = 0.65f),
                  primaryEdge.copy(alpha = 0.45f),
                  deepShadowEdge.copy(alpha = 0.65f)
                )
              ),
              start = Offset(0.5.dp.toPx(), 0f),
              end = Offset(0.5.dp.toPx(), h),
              strokeWidth = 1.dp.toPx()
            )
            // Soft ambient aurora aura behind medallion
            drawCircle(
              brush = Brush.radialGradient(
                colors = listOf(
                  primaryEdge.copy(alpha = if (isConnected) 0.32f * glowPulse else 0.14f * glowPulse),
                  secondaryAccent.copy(alpha = if (isConnected) 0.14f else 0.06f),
                  Color.Transparent
                ),
                center = coreCenter,
                radius = baseR * 1.95f
              ),
              radius = baseR * 1.95f,
              center = coreCenter
            )
            // Sculpted glassmorphic sacred medallion base
            val sphereR = baseR * 1.18f
            drawCircle(
              brush = Brush.radialGradient(
                colors = if (isLight) {
                  if (isConnected) listOf(Color(0xFFFFFFFF), Color(0xFFECFDF5), Color(0xFFC6F6E5))
                  else listOf(Color(0xFFFFFFFF), Color(0xFFF1F5F3), Color(0xFFD8E2DC))
                } else {
                  if (isConnected) listOf(Color(0xFF0D2E2E), Color(0xFF06191D), Color(0xFF02090D))
                  else listOf(Color(0xFF0F222D), Color(0xFF08131C), Color(0xFF03080E))
                },
                center = Offset(coreCenter.x - sphereR * 0.28f, coreCenter.y - sphereR * 0.28f),
                radius = sphereR * 1.40f
              ),
              radius = sphereR,
              center = coreCenter
            )
            // Double sacred containment ring (outer + inner hairline)
            drawCircle(
              brush = Brush.sweepGradient(
                colors = if (isConnected) {
                  if (isLight) listOf(Color(0xFF047857), Color(0xFF0E7490), Color(0xFFD97706), Color(0xFF059669), Color(0xFF047857))
                  else listOf(Color(0xFF34D399), Color(0xFF22D3EE), Color(0xFFFBBF24), Color(0xFF10B981), Color(0xFF34D399))
                } else {
                  if (isLight) listOf(Color(0xFF025352), Color(0xFF94A3B8), Color(0xFF0F766E), Color(0xFFCBD5E1), Color(0xFF025352))
                  else listOf(Color(0xFF2DD4BF), Color(0xFF1E3A4C), Color(0xFF5EEAD4), Color(0xFF134E4A), Color(0xFF2DD4BF))
                },
                center = coreCenter
              ),
              radius = sphereR,
              center = coreCenter,
              style = Stroke(width = 1.25.dp.toPx())
            )
            val innerClipR = sphereR * 0.90f
            drawCircle(
              color = (if (isConnected) secondaryAccent else primaryEdge).copy(alpha = if (isLight) 0.28f else 0.34f),
              radius = innerClipR,
              center = coreCenter,
              style = Stroke(width = 0.65.dp.toPx())
            )
            // 12 precision orbital degree ticks around the outer bezel
            for (t in 0 until 12) {
              val ang = (t * 30.0) * (Math.PI / 180.0)
              val r0 = sphereR * 0.92f
              val r1 = sphereR * 0.99f
              drawLine(
                color = (if (t % 3 == 0 && isConnected) goldAccent else brightHighlight).copy(alpha = if (t % 3 == 0) 0.72f else 0.30f),
                start = Offset(coreCenter.x + cos(ang).toFloat() * r0, coreCenter.y + sin(ang).toFloat() * r0),
                end = Offset(coreCenter.x + cos(ang).toFloat() * r1, coreCenter.y + sin(ang).toFloat() * r1),
                strokeWidth = if (t % 3 == 0) 1.0.dp.toPx() else 0.6.dp.toPx(),
                cap = StrokeCap.Round
              )
            }

            val medallionClipPath = Path().apply {
              addOval(
                androidx.compose.ui.geometry.Rect(
                  left = coreCenter.x - innerClipR,
                  top = coreCenter.y - innerClipR,
                  right = coreCenter.x + innerClipR,
                  bottom = coreCenter.y + innerClipR
                )
              )
            }

            if (isConnected) {
              // Dual phase-offset harmonic pulse ripples
              for (wIdx in 0..1) {
                val p = (radarWave + wIdx * 0.5f) % 1f
                val rWave = baseR * (0.42f + p * 1.05f)
                val alphaW = ((1f - p) * 0.52f).coerceIn(0f, 0.52f)
                drawCircle(
                  color = (if (wIdx == 0) secondaryAccent else primaryEdge).copy(alpha = alphaW),
                  radius = rWave,
                  center = coreCenter,
                  style = Stroke(width = 1.0.dp.toPx())
                )
              }

              // Authentic 19-Circle Sacred Flower of Life lattice clipped cleanly inside the medallion
              clipPath(medallionClipPath) {
                rotate(degrees = orbitAngle, pivot = coreCenter) {
                  val rUnit = innerClipR * 0.42f
                  val sqrt3 = 1.7320508f
                  val outerRingBrush = Brush.sweepGradient(
                    colors = if (isLight) listOf(
                      Color(0x99047857), Color(0x990E7490), Color(0x99D97706),
                      Color(0x99059669), Color(0x990E7490), Color(0x99047857)
                    ) else listOf(
                      Color(0xAA34D399), Color(0xAA22D3EE), Color(0xAAFBBF24),
                      Color(0xAA10B981), Color(0xAA38BDF8), Color(0xAA34D399)
                    ),
                    center = coreCenter
                  )
                  val innerPetalBrush = Brush.sweepGradient(
                    colors = if (isLight) listOf(
                      Color(0xFF047857), Color(0xFF0E7490), Color(0xFF059669),
                      Color(0xFFD97706), Color(0xFF047857)
                    ) else listOf(
                      Color(0xFFA7F3D0), Color(0xFF22D3EE), Color(0xFF34D399),
                      Color(0xFFFDE68A), Color(0xFFA7F3D0)
                    ),
                    center = coreCenter
                  )
                  // Ring 2 (12 outer circles: 6 axial at 2*rUnit + 6 interstitial at sqrt(3)*rUnit)
                  for (i in 0 until 6) {
                    val radA = (i * 60.0) * (Math.PI / 180.0)
                    val cAxial = Offset(
                      coreCenter.x + cos(radA).toFloat() * (rUnit * 2f),
                      coreCenter.y + sin(radA).toFloat() * (rUnit * 2f)
                    )
                    drawCircle(
                      brush = outerRingBrush,
                      radius = rUnit,
                      center = cAxial,
                      style = Stroke(width = 0.85.dp.toPx())
                    )
                    val radMid = (i * 60.0 + 30.0) * (Math.PI / 180.0)
                    val cMid = Offset(
                      coreCenter.x + cos(radMid).toFloat() * (rUnit * sqrt3),
                      coreCenter.y + sin(radMid).toFloat() * (rUnit * sqrt3)
                    )
                    drawCircle(
                      brush = outerRingBrush,
                      radius = rUnit,
                      center = cMid,
                      style = Stroke(width = 0.85.dp.toPx())
                    )
                  }
                  // Ring 1 (6 inner Seed-of-Life circles) + Center Circle
                  for (i in 0 until 6) {
                    val rad = (i * 60.0) * (Math.PI / 180.0)
                    val petalCenter = Offset(
                      coreCenter.x + cos(rad).toFloat() * rUnit,
                      coreCenter.y + sin(rad).toFloat() * rUnit
                    )
                    drawCircle(
                      brush = innerPetalBrush,
                      radius = rUnit,
                      center = petalCenter,
                      style = Stroke(width = 1.15.dp.toPx())
                    )
                  }
                  drawCircle(
                    brush = innerPetalBrush,
                    radius = rUnit,
                    center = coreCenter,
                    style = Stroke(width = 1.25.dp.toPx())
                  )
                }

                // Counter-rotating Sacred Star-Hexagram (Merkaba geometry) + 6 gold starlight nodes
                rotate(degrees = -orbitAngle * 0.65f, pivot = coreCenter) {
                  val rStar = innerClipR * 0.86f
                  val tri1 = Path()
                  val tri2 = Path()
                  for (i in 0 until 3) {
                    val a1 = (i * 120.0 - 90.0) * (Math.PI / 180.0)
                    val p1 = Offset(coreCenter.x + cos(a1).toFloat() * rStar, coreCenter.y + sin(a1).toFloat() * rStar)
                    if (i == 0) tri1.moveTo(p1.x, p1.y) else tri1.lineTo(p1.x, p1.y)

                    val a2 = (i * 120.0 + 90.0) * (Math.PI / 180.0)
                    val p2 = Offset(coreCenter.x + cos(a2).toFloat() * rStar, coreCenter.y + sin(a2).toFloat() * rStar)
                    if (i == 0) tri2.moveTo(p2.x, p2.y) else tri2.lineTo(p2.x, p2.y)
                  }
                  tri1.close()
                  tri2.close()
                  drawPath(tri1, color = goldAccent.copy(alpha = if (isLight) 0.42f else 0.48f), style = Stroke(width = 0.72.dp.toPx()))
                  drawPath(tri2, color = secondaryAccent.copy(alpha = if (isLight) 0.40f else 0.48f), style = Stroke(width = 0.72.dp.toPx()))
                  for (i in 0 until 6) {
                    val a = (i * 60.0 - 90.0) * (Math.PI / 180.0)
                    val node = Offset(coreCenter.x + cos(a).toFloat() * rStar, coreCenter.y + sin(a).toFloat() * rStar)
                    drawCircle(
                      color = if (i % 2 == 0) goldAccent else secondaryAccent,
                      radius = 1.35.dp.toPx(),
                      center = node
                    )
                  }
                }
              }

              // Luminous Emerald-Aqua Crystalline Core
              val coreGlowR = baseR * 0.42f * glowPulse.coerceAtMost(1.12f)
              drawCircle(
                brush = Brush.radialGradient(
                  colors = if (isLight) listOf(
                    Color(0xFFFFFFFF),
                    Color(0xFF34D399),
                    Color(0xFF0E7490).copy(alpha = 0.65f),
                    Color.Transparent
                  ) else listOf(
                    Color(0xFFFFFFFF),
                    Color(0xFF6EE7B7),
                    Color(0xFF22D3EE).copy(alpha = 0.72f),
                    Color.Transparent
                  ),
                  center = coreCenter,
                  radius = coreGlowR
                ),
                radius = coreGlowR,
                center = coreCenter
              )
              drawCircle(
                color = if (isLight) Color(0xFF047857) else Color(0xFFFFFFFF),
                radius = 1.6.dp.toPx(),
                center = coreCenter
              )
            } else {
              // Standby Mode: Minimalist Sacred Seed of Life + Rotating Crystalline Hexagon
              clipPath(medallionClipPath) {
                rotate(degrees = -orbitAngle * 0.55f, pivot = coreCenter) {
                  val rHex = innerClipR * 0.86f
                  val hexPath = Path()
                  for (i in 0 until 6) {
                    val rad = (i * 60.0) * (Math.PI / 180.0)
                    val vx = coreCenter.x + cos(rad).toFloat() * rHex
                    val vy = coreCenter.y + sin(rad).toFloat() * rHex
                    if (i == 0) hexPath.moveTo(vx, vy) else hexPath.lineTo(vx, vy)
                    drawCircle(
                      color = (if (isLight) Color(0xFF025352) else Color(0xFF5EEAD4)).copy(alpha = 0.78f),
                      radius = 1.15.dp.toPx(),
                      center = Offset(vx, vy)
                    )
                  }
                  hexPath.close()
                  drawPath(
                    path = hexPath,
                    color = (if (isLight) Color(0xFF64748B) else Color(0xFF2DD4BF)).copy(alpha = 0.36f),
                    style = Stroke(width = 0.75.dp.toPx())
                  )
                }
                rotate(degrees = orbitAngle * 0.85f, pivot = coreCenter) {
                  val rSeed = innerClipR * 0.44f
                  val seedBrush = Brush.sweepGradient(
                    colors = if (isLight) listOf(
                      Color(0xFF025352),
                      Color(0xFF0F766E),
                      Color(0xFF64748B),
                      Color(0xFF0D9488),
                      Color(0xFF025352)
                    ) else listOf(
                      Color(0xFF99F6E4),
                      Color(0xFF2DD4BF),
                      Color(0xFF64748B),
                      Color(0xFF14B8A6),
                      Color(0xFF99F6E4)
                    ),
                    center = coreCenter
                  )
                  for (i in 0 until 6) {
                    val rad = (i * 60.0) * (Math.PI / 180.0)
                    val cPos = Offset(
                      coreCenter.x + cos(rad).toFloat() * rSeed,
                      coreCenter.y + sin(rad).toFloat() * rSeed
                    )
                    drawCircle(
                      brush = seedBrush,
                      radius = rSeed,
                      center = cPos,
                      style = Stroke(width = 1.0.dp.toPx())
                    )
                  }
                  drawCircle(
                    color = (if (isLight) Color(0xFF025352) else Color(0xFF99F6E4)).copy(alpha = 0.85f),
                    radius = rSeed,
                    center = coreCenter,
                    style = Stroke(width = 1.1.dp.toPx())
                  )
                }
              }
              drawCircle(
                brush = Brush.radialGradient(
                  colors = if (isLight) listOf(
                    Color(0xFFFFFFFF),
                    Color(0xFF0F766E).copy(alpha = 0.65f),
                    Color.Transparent
                  ) else listOf(
                    Color(0xFFCCFBF1),
                    Color(0xFF2DD4BF).copy(alpha = 0.68f),
                    Color.Transparent
                  ),
                  center = coreCenter,
                  radius = baseR * 0.30f * glowPulse.coerceAtMost(1.06f)
                ),
                radius = baseR * 0.30f * glowPulse.coerceAtMost(1.06f),
                center = coreCenter
              )
            }
          }
          val statusLedColor = if (isLight) {
            if (isConnected) Color(0xFF059669) else Color(0xFF025352)
          } else {
            if (isConnected) Color(0xFF34D399) else Color(0xFF2DD4BF)
          }
          Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
              .align(Alignment.BottomCenter)
              .fillMaxWidth()
              .padding(horizontal = 4.dp, vertical = 4.5.dp)
              .height(16.dp)
          ) {
            Row(
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(3.5.dp)
            ) {
              Canvas(modifier = Modifier.size(8.dp)) {
                val c = Offset(size.width / 2f, size.height / 2f)
                val r = size.minDimension * 0.30f
                drawCircle(
                  brush = Brush.radialGradient(
                    colors = listOf(
                      statusLedColor.copy(alpha = 0.70f * statusLedBlink),
                      Color.Transparent
                    ),
                    center = c,
                    radius = r * 2.1f
                  ),
                  radius = r * 2.1f,
                  center = c
                )
                drawCircle(
                  color = statusLedColor.copy(alpha = statusLedBlink),
                  radius = r,
                  center = c
                )
              }
              Text(
                text = if (AppTheme.isFa) (if (isConnected) "متصل" else "متوقف") else (if (isConnected) "STARTED" else "STOPPED"),
                style = TextStyle(
                  color = brightHighlight,
                  fontSize = if (AppTheme.isFa) 9.sp else 8.5.sp,
                  fontWeight = FontWeight.ExtraBold,
                  fontFamily = FontFamily.Monospace,
                  letterSpacing = if (AppTheme.isFa) 0.sp else 0.6.sp,
                  shadow = if (isLight) null else Shadow(
                    color = Color(0xCC000000),
                    offset = Offset(0.8f, 1.2f),
                    blurRadius = 2f
                  )
                ),
                maxLines = 1
              )
            }
          }
        }
      }
      Canvas(modifier = Modifier.matchParentSize()) {
        val w = size.width
        val h = size.height
        val cr = androidx.compose.ui.geometry.CornerRadius(12.dp.toPx(), 12.dp.toPx())
        drawRoundRect(
          brush = Brush.horizontalGradient(
            colors = if (isLight) listOf(
              Color(0xFFB2BEB5),
              Color(0xFF8F9E95),
              primaryEdge.copy(alpha = 0.78f)
            ) else listOf(
              primaryEdge.copy(alpha = 0.72f),
              Color(0x40FFFFFF),
              brightHighlight.copy(alpha = 0.85f)
            )
          ),
          topLeft = Offset(0.6.dp.toPx(), 0.6.dp.toPx()),
          size = Size(w - 1.2.dp.toPx(), h - 1.2.dp.toPx()),
          cornerRadius = cr,
          style = Stroke(width = 1.2.dp.toPx())
        )
        drawLine(
          brush = Brush.horizontalGradient(
            colors = if (isLight) listOf(
              Color.Transparent,
              Color(0xFFFFFFFF),
              Color.Transparent
            ) else listOf(
              Color.Transparent,
              primaryEdge.copy(alpha = 0.55f),
              brightHighlight.copy(alpha = 0.80f),
              Color.Transparent
            )
          ),
          start = Offset(12.dp.toPx(), 1.2.dp.toPx()),
          end = Offset(w - 12.dp.toPx(), 1.2.dp.toPx()),
          strokeWidth = 1.dp.toPx(),
          cap = StrokeCap.Round
        )
      }
    }
  }
}
@Composable
fun Kpc3DWordmark(
  modifier: Modifier = Modifier,
  sizeSp: Float = 22f,
  alignLeft: Boolean = false
) {
  val isLight = AppTheme.isLight
  val baseStyle = TextStyle(
    fontSize = sizeSp.sp,
    fontWeight = FontWeight.Black,
    fontFamily = FontFamily.Monospace,
    fontStyle = FontStyle.Italic,
    letterSpacing = (-0.5).sp
  )
  val frontStyled = buildAnnotatedString {
    // K: Sculpted Myrtle Teal (#317873)
    withStyle(
      SpanStyle(
        brush = Brush.verticalGradient(
          colors = if (isLight) listOf(Color(0xFF479C95), Color(0xFF317873), Color(0xFF1F5450))
          else listOf(Color(0xFF5FB8B0), Color(0xFF317873), Color(0xFF1E524E))
        )
      )
    ) { append("K") }
    // p (middle accent): Luminous White Smoke -> Ash Gray (#F5F5F5 -> #B2BEB5)
    withStyle(
      SpanStyle(
        brush = Brush.verticalGradient(
          colors = if (isLight) listOf(Color(0xFFF5F5F5), Color(0xFFB2BEB5), Color(0xFF7D8E87))
          else listOf(Color(0xFFF5F5F5), Color(0xFFD9E1DC), Color(0xFFB2BEB5))
        )
      )
    ) { append("p") }
    // C: Metallic Ash -> Myrtle Teal blend
    withStyle(
      SpanStyle(
        brush = Brush.verticalGradient(
          colors = if (isLight) listOf(Color(0xFFB2BEB5), Color(0xFF317873), Color(0xFF1C4B47))
          else listOf(Color(0xFFF5F5F5), Color(0xFFB2BEB5), Color(0xFF317873))
        )
      )
    ) { append("C") }
  }

  CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
    Box(
      contentAlignment = if (alignLeft) Alignment.CenterStart else Alignment.Center,
      modifier = modifier.graphicsLayer {
        scaleX = 1.24f
        scaleY = 0.80f
        transformOrigin = if (alignLeft) {
          androidx.compose.ui.graphics.TransformOrigin(0f, 0.5f)
        } else {
          androidx.compose.ui.graphics.TransformOrigin.Center
        }
      }
    ) {
      // Layer 1: Soft floating drop shadow
      Text(
        text = "KpC",
        style = baseStyle.copy(
          color = if (isLight) Color(0x30143A37) else Color(0x88020B0A),
          shadow = Shadow(
            color = if (isLight) Color(0x55317873) else Color(0xCC030F0E),
            offset = Offset(1.5f, 3.0f),
            blurRadius = 11f
          )
        ),
        modifier = Modifier.offset(x = 2.2.dp, y = 2.6.dp)
      )
      // Layer 2: Deep 3D extrusion wall (back)
      Text(
        text = "KpC",
        style = baseStyle.copy(color = if (isLight) Color(0xFF183D3A) else Color(0xFF102A28)),
        modifier = Modifier.offset(x = 1.4.dp, y = 1.6.dp)
      )
      // Layer 3: Mid 3D bevel extrusion
      Text(
        text = "KpC",
        style = baseStyle.copy(color = if (isLight) Color(0xFF255C57) else Color(0xFF1D4D49)),
        modifier = Modifier.offset(x = 0.7.dp, y = 0.8.dp)
      )
      // Layer 4: Glossy 3D sculpted front face
      Text(
        text = frontStyled,
        style = baseStyle
      )
    }
  }
}
@Composable
fun KpcDrawerIconBadge(
  icon: ImageVector,
  tint: Color
) {
  Box(
    contentAlignment = Alignment.Center,
    modifier = Modifier
      .size(28.dp)
      .clip(RoundedCornerShape(8.dp))
      .background(tint.copy(alpha = if (AppTheme.isLight) 0.12f else 0.15f))
      .border(0.7.dp, tint.copy(alpha = 0.32f), RoundedCornerShape(8.dp))
  ) {
    Icon(
      imageVector = icon,
      contentDescription = null,
      tint = tint,
      modifier = Modifier.size(16.dp)
    )
  }
}

@Composable
fun KpcSpeedTestAllIcon(
  isTesting: Boolean,
  accentColor: Color,
  trackColor: Color,
  modifier: Modifier = Modifier
) {
  val spinAngle = if (isTesting) {
    val inf = rememberInfiniteTransition(label = "SpeedAllSpin")
    val a by inf.animateFloat(
      initialValue = 0f,
      targetValue = 360f,
      animationSpec = infiniteRepeatable(
        animation = tween(durationMillis = 900, easing = LinearEasing),
        repeatMode = RepeatMode.Restart
      ),
      label = "spinAngle"
    )
    a
  } else 0f

  Canvas(modifier = modifier.size(20.dp)) {
    val w = size.width
    val h = size.height
    val strokePx = 2.dp.toPx()
    val inset = strokePx / 2f
    val arcSize = Size(w - strokePx, h - strokePx)

    if (isTesting) {
      drawArc(
        color = trackColor.copy(alpha = 0.25f),
        startAngle = 0f,
        sweepAngle = 360f,
        useCenter = false,
        topLeft = Offset(inset, inset),
        size = arcSize,
        style = Stroke(width = strokePx, cap = StrokeCap.Round)
      )
      drawArc(
        color = accentColor,
        startAngle = spinAngle,
        sweepAngle = 120f,
        useCenter = false,
        topLeft = Offset(inset, inset),
        size = arcSize,
        style = Stroke(width = strokePx, cap = StrokeCap.Round)
      )
    } else {
      drawArc(
        color = trackColor.copy(alpha = 0.35f),
        startAngle = 135f,
        sweepAngle = 270f,
        useCenter = false,
        topLeft = Offset(inset, inset),
        size = arcSize,
        style = Stroke(width = strokePx, cap = StrokeCap.Round)
      )
      drawArc(
        color = accentColor,
        startAngle = 135f,
        sweepAngle = 185f,
        useCenter = false,
        topLeft = Offset(inset, inset),
        size = arcSize,
        style = Stroke(width = strokePx, cap = StrokeCap.Round)
      )
    }

    val boltPath = Path().apply {
      moveTo(w * 0.56f, h * 0.24f)
      lineTo(w * 0.37f, h * 0.54f)
      lineTo(w * 0.51f, h * 0.54f)
      lineTo(w * 0.44f, h * 0.78f)
      lineTo(w * 0.64f, h * 0.46f)
      lineTo(w * 0.50f, h * 0.46f)
      close()
    }
    drawPath(path = boltPath, color = accentColor)
  }
}

@Composable
fun PlusMenuUniformCard(
  icon: ImageVector,
  accentColor: Color,
  title: String,
  subtitle: String,
  onClick: () -> Unit
) {
  val endColor = Color(
    red = (accentColor.red * 0.72f).coerceIn(0f, 1f),
    green = (accentColor.green * 0.72f).coerceIn(0f, 1f),
    blue = (accentColor.blue * 0.85f).coerceIn(0f, 1f),
    alpha = 1f
  )
  KpcSculptedActionRow(
    icon = icon,
    colorStart = accentColor,
    colorEnd = endColor,
    title = title,
    subtitle = subtitle,
    onClick = onClick
  )
}
// === KPC_SERVERS_STATUS_HEADER_START ===
@Composable
private fun KpcServersStatusHeader(
  successCount: Int,
  timeoutCount: Int,
  selectedMode: Int,
  isMenuExpanded: Boolean,
  isPinging: Boolean = false,
  onToggleMenu: () -> Unit,
  onSelectMode: (Int) -> Unit,
  onSortByPing: () -> Unit,
  onTcpingAll: () -> Unit,
  onDeleteInvalid: () -> Unit,
  onExportAll: () -> Unit,
  onUpdateSubscription: () -> Unit
) {
  val totalCount = successCount + timeoutCount
  val isLight = AppTheme.isLight
  val infiniteTransition = rememberInfiniteTransition(label = "ServersBlinkingLeds")
  val blinkAlpha by infiniteTransition.animateFloat(
    initialValue = 0.22f,
    targetValue = 1.0f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = 550, easing = FastOutSlowInEasing),
      repeatMode = RepeatMode.Reverse
    ),
    label = "blinkAlpha"
  )
  val haloPulse by infiniteTransition.animateFloat(
    initialValue = 0.80f,
    targetValue = 1.85f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = 1100, easing = FastOutSlowInEasing),
      repeatMode = RepeatMode.Restart
    ),
    label = "haloPulse"
  )
  val arrowRotation by androidx.compose.animation.core.animateFloatAsState(
    targetValue = if (isMenuExpanded) 180f else 0f,
    animationSpec = tween(durationMillis = 220, easing = FastOutSlowInEasing),
    label = "arrowRotation"
  )
  val isFa = AppTheme.isFa
  val activeFilterLabel = when (selectedMode) {
    1 -> if (isFa) "متصل" else "SUCCESS"
    2 -> if (isFa) "تایم‌اوت" else "TIMEOUT"
    else -> if (isFa) "همه" else "ALL"
  }
  val configColor = if (isLight) Color(0xFF025352) else Color(0xFF2DD4BF)
  val flagRedColor = if (isLight) Color(0xFFB91C1C) else Color(0xFF841617)
  val barBg = if (isLight) Color(0xFFFFFFFF) else Color(0xFF071B2B)
  val barBorder = if (isLight) Color(0xFFB2BEB5) else Color(0xFF193952)
  val menuBg = if (isLight) Color(0xFFECEFED) else Color(0xFF041320)
  val rowSelectedBg = if (isLight) Color(0xFFE1ECEA) else Color(0xFF0B2838)
  val rowNormalBg = if (isLight) Color(0xFFFFFFFF) else Color(0xFF071A2A)

  Column(
    modifier = Modifier
      .fillMaxWidth()
      .padding(horizontal = 4.dp, vertical = 4.dp)
  ) {
    Row(
      modifier = Modifier
        .fillMaxWidth()
        .clip(RoundedCornerShape(10.dp))
        .background(barBg)
        .border(0.85.dp, barBorder, RoundedCornerShape(10.dp))
        .clickable { onToggleMenu() }
        .padding(horizontal = 10.dp, vertical = 8.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.SpaceBetween
    ) {
      Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
      ) {
        val baseTitle = if (isFa) "کانفیگ‌ها" else "CONFIG"
        Text(
          text = if (selectedMode == 0) baseTitle else "$baseTitle ($activeFilterLabel)",
          color = AppTheme.GrayLight,
          fontSize = 12.sp,
          fontWeight = FontWeight.ExtraBold,
          fontFamily = FontFamily.Monospace,
          letterSpacing = if (isFa) 0.sp else 0.8.sp
        )
        Canvas(
          modifier = Modifier
            .size(10.dp)
            .graphicsLayer { rotationZ = arrowRotation }
        ) {
          val w = size.width
          val h = size.height
          val chevronPath = Path().apply {
            moveTo(w * 0.18f, h * 0.32f)
            lineTo(w * 0.50f, h * 0.72f)
            lineTo(w * 0.82f, h * 0.32f)
          }
          drawPath(
            path = chevronPath,
            color = if (isLight) Color(0xFF696969) else Color(0xFF94A3B8),
            style = androidx.compose.ui.graphics.drawscope.Stroke(
              width = 1.8.dp.toPx(),
              cap = androidx.compose.ui.graphics.StrokeCap.Round,
              join = androidx.compose.ui.graphics.StrokeJoin.Round
            )
          )
        }
      }
      Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
      ) {
        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(4.5.dp)
        ) {
          KpcBlinkingLedDot(isSuccess = true, blinkAlpha = blinkAlpha, haloPulse = haloPulse)
          Text(
            text = successCount.toString(),
            color = configColor,
            fontSize = 10.sp,
            fontWeight = FontWeight.ExtraBold,
            fontFamily = FontFamily.Monospace
          )
        }
        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(4.5.dp)
        ) {
          KpcBlinkingLedDot(isSuccess = false, blinkAlpha = blinkAlpha, haloPulse = haloPulse)
          Text(
            text = timeoutCount.toString(),
            color = flagRedColor,
            fontSize = 10.sp,
            fontWeight = FontWeight.ExtraBold,
            fontFamily = FontFamily.Monospace
          )
        }
      }
    }
    AnimatedVisibility(
      visible = isMenuExpanded,
      enter = expandVertically(tween(180)) + fadeIn(tween(150)),
      exit = shrinkVertically(tween(150)) + fadeOut(tween(120))
    ) {
      Column(
        modifier = Modifier
          .fillMaxWidth()
          .padding(top = 6.dp)
          .clip(RoundedCornerShape(10.dp))
          .background(menuBg)
          .border(0.85.dp, barBorder, RoundedCornerShape(10.dp))
          .padding(8.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
      ) {
        // Filter Chips Row (All | Success | Timeout)
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
          listOf(
            Triple(0, if (isFa) "همه ($totalCount)" else "All ($totalCount)", configColor),
            Triple(1, if (isFa) "سالم ($successCount)" else "OK ($successCount)", if (isLight) Color(0xFF059669) else Color(0xFF2DD4BF)),
            Triple(2, if (isFa) "تایم‌اوت ($timeoutCount)" else "Fail ($timeoutCount)", flagRedColor)
          ).forEach { (modeIdx, lbl, accent) ->
            val sel = selectedMode == modeIdx
            Surface(
              color = if (sel) rowSelectedBg else rowNormalBg,
              shape = RoundedCornerShape(7.dp),
              border = androidx.compose.foundation.BorderStroke(if (sel) 1.dp else 0.7.dp, if (sel) accent else barBorder),
              modifier = Modifier
                .weight(1f)
                .clickable { onSelectMode(modeIdx) }
            ) {
              Text(
                text = lbl,
                color = if (sel) accent else AppTheme.GrayLight,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.ExtraBold,
                fontFamily = FontFamily.Monospace,
                textAlign = TextAlign.Center,
                maxLines = 1,
                modifier = Modifier.padding(vertical = 7.dp, horizontal = 4.dp)
              )
            }
          }
        }

        HorizontalDivider(color = barBorder, thickness = 0.7.dp)

        // Quick Config Header Actions: Sort by Ping | Tcping All
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
          Surface(
            color = rowNormalBg,
            shape = RoundedCornerShape(8.dp),
            border = androidx.compose.foundation.BorderStroke(0.75.dp, barBorder),
            modifier = Modifier
              .weight(1f)
              .clickable { onSortByPing() }
          ) {
            Row(
              modifier = Modifier.padding(horizontal = 9.dp, vertical = 8.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
              Icon(Icons.Rounded.SwapVert, contentDescription = null, tint = if (isLight) Color(0xFF059669) else Color(0xFF34D399), modifier = Modifier.size(15.dp))
              Text(
                text = if (isFa) "مرتب‌سازی پینگ" else "Sort by Ping",
                color = AppTheme.GrayLight,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
              )
            }
          }
          Surface(
            color = rowNormalBg,
            shape = RoundedCornerShape(8.dp),
            border = androidx.compose.foundation.BorderStroke(0.75.dp, barBorder),
            modifier = Modifier
              .weight(1f)
              .clickable { onTcpingAll() }
          ) {
            Row(
              modifier = Modifier.padding(horizontal = 9.dp, vertical = 8.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
              Icon(if (isPinging) Icons.Rounded.Sync else Icons.Rounded.NetworkCheck, contentDescription = null, tint = configColor, modifier = Modifier.size(15.dp))
              Text(
                text = if (isFa) "تست Tcping همه" else "Tcping All",
                color = AppTheme.GrayLight,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
              )
            }
          }
        }

        // Export All Configs | Update Subscription
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
          Surface(
            color = rowNormalBg,
            shape = RoundedCornerShape(8.dp),
            border = androidx.compose.foundation.BorderStroke(0.75.dp, barBorder),
            modifier = Modifier
              .weight(1f)
              .clickable { onExportAll() }
          ) {
            Row(
              modifier = Modifier.padding(horizontal = 9.dp, vertical = 8.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
              Icon(Icons.Rounded.IosShare, contentDescription = null, tint = if (isLight) Color(0xFF0369A1) else Color(0xFF38BDF8), modifier = Modifier.size(14.dp))
              Text(
                text = if (isFa) "کپی همه کانفیگ‌ها" else "Export All Configs",
                color = AppTheme.GrayLight,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
              )
            }
          }
          Surface(
            color = rowNormalBg,
            shape = RoundedCornerShape(8.dp),
            border = androidx.compose.foundation.BorderStroke(0.75.dp, barBorder),
            modifier = Modifier
              .weight(1f)
              .clickable { onUpdateSubscription() }
          ) {
            Row(
              modifier = Modifier.padding(horizontal = 9.dp, vertical = 8.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
              Icon(Icons.Rounded.Sync, contentDescription = null, tint = configColor, modifier = Modifier.size(15.dp))
              Text(
                text = if (isFa) "آپدیت اشتراک‌ها" else "Update Subscription",
                color = AppTheme.GrayLight,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
              )
            }
          }
        }

        // Delete All Invalid Configurations
        Surface(
          color = if (isLight) Color(0xFFFEF2F2) else Color(0x22EF4444),
          shape = RoundedCornerShape(8.dp),
          border = androidx.compose.foundation.BorderStroke(0.8.dp, if (isLight) Color(0xFFFCA5A5) else Color(0x66F87171)),
          modifier = Modifier
            .fillMaxWidth()
            .clickable { onDeleteInvalid() }
        ) {
          Row(
            modifier = Modifier
              .fillMaxWidth()
              .padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
          ) {
            Text(
              text = if (isFa) "حذف تمام کانفیگ‌های نامعتبر / تایم‌اوت" else "Delete All Invalid Configurations",
              color = if (isLight) Color(0xFFB91C1C) else Color(0xFFFCA5A5),
              fontSize = 10.5.sp,
              fontWeight = FontWeight.ExtraBold
            )
          }
        }
      }
    }
  }
}
@Composable
private fun KpcBlinkingLedDot(
  isSuccess: Boolean,
  blinkAlpha: Float,
  haloPulse: Float
) {
  val ledColor = if (isSuccess) (if (AppTheme.isLight) Color(0xFF059669) else Color(0xFF2DD4BF)) else (if (AppTheme.isLight) Color(0xFFB91C1C) else Color(0xFF841617))
  Box(
    contentAlignment = Alignment.Center,
    modifier = Modifier.size(12.dp)
  ) {
    Canvas(modifier = Modifier.fillMaxSize()) {
      val c = Offset(size.width / 2f, size.height / 2f)
      val baseR = size.minDimension * 0.28f
      drawCircle(
        color = ledColor.copy(alpha = (1f - (haloPulse - 0.8f)).coerceIn(0f, 0.55f) * blinkAlpha),
        radius = baseR * haloPulse,
        center = c
      )
      drawCircle(
        brush = Brush.radialGradient(
          colors = listOf(
            ledColor.copy(alpha = 0.75f * blinkAlpha),
            Color.Transparent
          ),
          center = c,
          radius = baseR * 1.8f
        ),
        radius = baseR * 1.8f,
        center = c
      )
      drawCircle(
        color = ledColor.copy(alpha = (0.35f + 0.65f * blinkAlpha).coerceIn(0f, 1f)),
        radius = baseR,
        center = c
      )
    }
  }
}
// === KPC_SERVERS_STATUS_HEADER_END ===
// === KPC_CONFIG_EDIT_SYNC_START ===
private object KpcConfigEditSynchronizer {

    fun syncUriWithEditedFields(
        originalUri: String,
        newName: String? = null,
        newAddress: String? = null,
        newPort: Int? = null,
        newSni: String? = null,
        newAllowInsecure: Boolean? = null
    ): String {
        val trimmed = originalUri.trim()
        if (trimmed.isEmpty()) return originalUri

        // Case 1: Raw JSON Config
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            return try {
                val root = org.json.JSONObject(trimmed)
                if (!newName.isNullOrBlank()) {
                    root.put("remarks", newName)
                    root.put("ps", newName)
                }
                val outbounds = root.optJSONArray("outbounds")
                if (outbounds != null) {
                    for (i in 0 until outbounds.length()) {
                        val out = outbounds.optJSONObject(i) ?: continue
                        val tag = out.optString("tag", "").lowercase()
                        if (tag == "direct" || tag == "block" || tag == "dns-out") continue

                        // Update address / port in settings if provided
                        val settings = out.optJSONObject("settings")
                        if (settings != null) {
                            if (!newAddress.isNullOrBlank() && settings.has("address")) {
                                settings.put("address", newAddress)
                            }
                            if (newPort != null && newPort > 0 && settings.has("port")) {
                                settings.put("port", newPort)
                            }
                            val vnext = settings.optJSONArray("vnext")?.optJSONObject(0)
                            if (vnext != null) {
                                if (!newAddress.isNullOrBlank()) vnext.put("address", newAddress)
                                if (newPort != null && newPort > 0) vnext.put("port", newPort)
                            }
                            val srv = settings.optJSONArray("servers")?.optJSONObject(0)
                            if (srv != null) {
                                if (!newAddress.isNullOrBlank()) srv.put("address", newAddress)
                                if (newPort != null && newPort > 0) srv.put("port", newPort)
                            }
                        }

                        // Detect Sing-box vs Xray outbound schema before mutating TLS/Reality fields
                        val isSingBoxOut = out.has("type") && !out.has("protocol")
                        if (isSingBoxOut) {
                            if (!newAddress.isNullOrBlank() && out.has("server")) out.put("server", newAddress)
                            if (newPort != null && newPort > 0 && out.has("server_port")) out.put("server_port", newPort)
                            val sbTls = out.optJSONObject("tls")
                            if (sbTls != null) {
                                if (newAllowInsecure != null) sbTls.put("insecure", newAllowInsecure)
                                if (newSni != null && newSni.isNotBlank()) sbTls.put("server_name", newSni)
                            }
                        } else {
                            val stream = out.optJSONObject("streamSettings")
                            if (stream != null) {
                                val sec = stream.optString("security", "").lowercase()
                                if (sec == "reality") {
                                    val reality = stream.optJSONObject("realitySettings")
                                    if (reality != null && !newSni.isNullOrBlank()) {
                                        reality.put("serverName", newSni)
                                    }
                                } else {
                                    val tls = stream.optJSONObject("tlsSettings") ?: org.json.JSONObject().also { stream.put("tlsSettings", it) }
                                    if (newAllowInsecure != null) {
                                        tls.put("allowInsecure", newAllowInsecure)
                                    }
                                    if (!newSni.isNullOrBlank()) {
                                        tls.put("serverName", newSni)
                                    }
                                }
                            }
                        }
                    }
                }
                root.toString()
            } catch (_: Throwable) {
                originalUri
            }
        }

        // Case 2: vmess:// Base64 JSON link
        if (trimmed.startsWith("vmess://", ignoreCase = true)) {
            val b64Part = trimmed.substring(8).substringBefore("#").trim()
            if (!b64Part.contains("@")) {
                try {
                    val padded = b64Part.padEnd((b64Part.length + 3) / 4 * 4, '=')
                    val decodedBytes = try {
                        android.util.Base64.decode(padded, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP)
                    } catch (_: Throwable) {
                        android.util.Base64.decode(padded, android.util.Base64.DEFAULT)
                    }
                    val jsonStr = String(decodedBytes, Charsets.UTF_8).trim()
                    if (jsonStr.startsWith("{")) {
                        val obj = org.json.JSONObject(jsonStr)
                        if (!newName.isNullOrBlank()) obj.put("ps", newName)
                        if (!newAddress.isNullOrBlank()) obj.put("add", newAddress)
                        if (newPort != null && newPort > 0) obj.put("port", newPort)
                        if (newSni != null && newSni.isNotBlank()) {
                            obj.put("sni", newSni)
                            if (obj.optString("host").isBlank()) obj.put("host", newSni)
                        }
                        if (newAllowInsecure != null) {
                            obj.put("allowInsecure", newAllowInsecure)
                            obj.put("insecure", if (newAllowInsecure) 1 else 0)
                            obj.put("verify_cert", !newAllowInsecure)
                        }
                        val reEncoded = android.util.Base64.encodeToString(
                            obj.toString().toByteArray(Charsets.UTF_8),
                            android.util.Base64.NO_WRAP
                        )
                        return "vmess://$reEncoded"
                    }
                } catch (_: Throwable) {}
            }
        }

        // Case 3: Standard URI (vless://, trojan://, hysteria2://, hy2://, hysteria://, tuic://, ss://)
        return try {
            val schemeSep = trimmed.indexOf("://")
            if (schemeSep <= 0) return originalUri
            val scheme = trimmed.substring(0, schemeSep)
            val afterScheme = trimmed.substring(schemeSep + 3)

            val oldFragment = if (afterScheme.contains("#")) afterScheme.substringAfter("#") else ""
            val beforeFrag = afterScheme.substringBefore("#")

            val oldQuery = if (beforeFrag.contains("?")) beforeFrag.substringAfter("?") else ""
            val authorityAndPath = beforeFrag.substringBefore("?")

            val hasSlash = authorityAndPath.contains("/")
            val authority = if (hasSlash) authorityAndPath.substringBefore("/") else authorityAndPath
            val pathPart = if (hasSlash) "/" + authorityAndPath.substringAfter("/") else ""

            val atIdx = authority.lastIndexOf("@")
            val userInfoPart = if (atIdx >= 0) authority.substring(0, atIdx + 1) else ""
            val hostPortPart = if (atIdx >= 0) authority.substring(atIdx + 1) else authority

            var currentHost = ""
            var currentPort = ""
            if (hostPortPart.startsWith("[")) {
                val closeB = hostPortPart.indexOf("]")
                if (closeB > 0) {
                    currentHost = hostPortPart.substring(0, closeB + 1)
                    if (closeB + 1 < hostPortPart.length && hostPortPart[closeB + 1] == ':') {
                        currentPort = hostPortPart.substring(closeB + 2)
                    }
                } else {
                    currentHost = hostPortPart
                }
            } else {
                val colonIdx = hostPortPart.lastIndexOf(":")
                if (colonIdx > 0) {
                    currentHost = hostPortPart.substring(0, colonIdx)
                    currentPort = hostPortPart.substring(colonIdx + 1)
                } else {
                    currentHost = hostPortPart
                }
            }

            val finalHost = if (!newAddress.isNullOrBlank()) {
                if (newAddress.contains(":") && !newAddress.startsWith("[")) "[$newAddress]" else newAddress.trim()
            } else {
                currentHost
            }
            val finalPort = if (newPort != null && newPort > 0) newPort.toString() else currentPort

            val finalHostPort = if (finalPort.isNotEmpty()) "$finalHost:$finalPort" else finalHost

            // Preserve query parameter order while updating edited keys
            val queryPairs = linkedMapOf<String, String>()
            if (oldQuery.isNotEmpty()) {
                for (pair in oldQuery.split("&")) {
                    if (pair.isBlank()) continue
                    val eq = pair.indexOf("=")
                    if (eq > 0) {
                        val k = pair.substring(0, eq)
                        val v = pair.substring(eq + 1)
                        queryPairs[k] = v
                    } else {
                        queryPairs[pair] = ""
                    }
                }
            }

            if (newSni != null) {
                val cleanSni = newSni.trim()
                if (cleanSni.isNotEmpty()) {
                    // Remove case-variants of sni/peer first
                    val sniKeys = queryPairs.keys.filter { it.equals("sni", true) || it.equals("peer", true) }
                    for (k in sniKeys) queryPairs.remove(k)
                    queryPairs["sni"] = java.net.URLEncoder.encode(cleanSni, "UTF-8")
                }
            }

            if (newAllowInsecure != null) {
                val insecKeys = queryPairs.keys.filter {
                    it.equals("allowInsecure", true) ||
                    it.equals("allow_insecure", true) ||
                    it.equals("insecure", true) ||
                    it.equals("skip-cert-verify", true)
                }
                for (k in insecKeys) queryPairs.remove(k)
                val flagVal = if (newAllowInsecure) "1" else "0"
                queryPairs["allowInsecure"] = flagVal
                queryPairs["insecure"] = flagVal
            }

            val rebuiltQuery = if (queryPairs.isNotEmpty()) {
                "?" + queryPairs.entries.joinToString("&") { (k, v) ->
                    if (v.isEmpty()) k else "$k=$v"
                }
            } else {
                ""
            }

            val finalFragment = when {
                !newName.isNullOrBlank() -> "#" + java.net.URLEncoder.encode(newName.trim(), "UTF-8").replace("+", "%20")
                oldFragment.isNotEmpty() -> "#$oldFragment"
                else -> ""
            }

            val slashIfNeeded = if (pathPart.isNotEmpty()) pathPart else if (rebuiltQuery.isNotEmpty()) "/" else ""
            "$scheme://$userInfoPart$finalHostPort$slashIfNeeded$rebuiltQuery$finalFragment"
        } catch (_: Throwable) {
            originalUri
        }
    }

}
// === KPC_CONFIG_EDIT_SYNC_END ===
