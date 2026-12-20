package com.example.vpnclient.parser

import android.util.Base64
import com.example.vpnclient.core.AetherBridge
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import java.util.zip.Deflater
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater

data class AmneziaPersonalServerSetup(
    val serverHost: String,
    val serverPort: Int,
    val sshPort: Int,
    val sshBanner: String,
    val clientPrivateKey: String,
    val clientPublicKey: String,
    val serverPrivateKey: String,
    val serverPublicKey: String,
    val presharedKey: String,
    val clientTunnelIp: String,
    val jc: Int,
    val jmin: Int,
    val jmax: Int,
    val s1: Int,
    val s2: Int,
    val h1: Long,
    val h2: Long,
    val h3: Long,
    val h4: Long,
    val oneLineInstallCommand: String,
    val sshInstalled: Boolean = false,
    val statusMessage: String,
    val s3: Int = 0,
    val s4: Int = 0,
    val i1: String = "",
    val headerProtectionKey: String = "",
    val contentPaddingAddition: String = "",
    val randomTrailers: Boolean = false,
    val disableCookies: Boolean = false,
    val rekeyAfterTime: String = "",
    val keepaliveTimeout: String = "",
    val awgVersion: Int = 3,
    val rawBashScript: String = ""
)

object AmneziaConfigDecoder {
    private val secureRandom = SecureRandom()

    private fun urlEncodeStrict(value: String): String {
        return try {
            URLEncoder.encode(value.trim(), "UTF-8")
        } catch (_: Throwable) {
            value.trim()
        }
    }

    fun parseHeaderLong(raw: String?, defaultVal: Long): Long {
        if (raw.isNullOrBlank()) return defaultVal
        val clean = raw.trim().split(",", " ", "\t").firstOrNull()?.trim() ?: return defaultVal
        val minPart = clean.substringBefore("-").trim()
        return minPart.toLongOrNull() ?: minPart.toUIntOrNull()?.toLong() ?: defaultVal
    }

    fun parseHeaderMaxLong(raw: String?, defaultVal: Long): Long {
        if (raw.isNullOrBlank()) return defaultVal
        val clean = raw.trim().split(",", " ", "\t").firstOrNull()?.trim() ?: return defaultVal
        if (!clean.contains("-")) return parseHeaderLong(clean, defaultVal)
        val maxPart = clean.substringAfter("-").trim()
        return maxPart.toLongOrNull() ?: maxPart.toUIntOrNull()?.toLong() ?: parseHeaderLong(clean, defaultVal)
    }

    fun parseHeaderInt(raw: String?, defaultVal: Int): Int =
        parseHeaderLong(raw, defaultVal.toLong()).toInt()

    fun parseRangeBounds(raw: String?): Pair<Int, Int>? {
        if (raw.isNullOrBlank()) return null
        val clean = raw.trim().split(",", " ", "\t").firstOrNull()?.trim() ?: return null
        if (!clean.contains("-")) {
            val single = clean.toIntOrNull()?.coerceIn(0, 65535) ?: return null
            return single to single
        }
        val lo = clean.substringBefore("-").trim().toIntOrNull()?.coerceIn(0, 65535) ?: return null
        val hi = clean.substringAfter("-").trim().toIntOrNull()?.coerceIn(0, 65535) ?: return lo to lo
        return minOf(lo, hi) to maxOf(lo, hi)
    }

    fun pickRangeInt(raw: String?, defaultVal: Int): Int {
        val bounds = parseRangeBounds(raw) ?: return defaultVal
        if (bounds.second <= bounds.first) return bounds.first
        return bounds.first + secureRandom.nextInt(bounds.second - bounds.first + 1)
    }

    fun generateHeaderProtectionKeyBase64(): String {
        val key = ByteArray(32).also { secureRandom.nextBytes(it) }
        return Base64.encodeToString(key, Base64.NO_WRAP)
    }

    fun isAmneziaJson(text: String): Boolean {
        val t = text.trim()
        if (!t.startsWith("{") || !t.endsWith("}")) return false
        val low = t.lowercase()
        return low.contains("\"containers\"") ||
            low.contains("\"last_config\"") ||
            low.contains("\"amnezia-awg\"") ||
            low.contains("\"amnezia-awg2\"") ||
            low.contains("\"amnezia-awg3\"") ||
            low.contains("\"amnezia-awg31\"") ||
            low.contains("\"headerprotectionkey\"") ||
            low.contains("\"header_protection_key\"") ||
            low.contains("\"contentpaddingaddition\"") ||
            low.contains("\"content_padding_addition\"") ||
            (low.contains("\"client_priv_key\"") && low.contains("\"server_pub_key\"")) ||
            (low.contains("\"awg\"") && (low.contains("\"h1\"") || low.contains("\"jc\"")))
    }

    fun normalizeInput(rawInput: String): String {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) return trimmed
        if (trimmed.startsWith("vpn://", ignoreCase = true)) {
            val hashIdx = trimmed.indexOf('#')
            val customRemark = if (hashIdx != -1 && hashIdx + 1 < trimmed.length) {
                try { java.net.URLDecoder.decode(trimmed.substring(hashIdx + 1), "UTF-8") } catch (_: Throwable) { trimmed.substring(hashIdx + 1) }
            } else "AmneziaWG"
            val decodedText = decodeVpnUriPayload(trimmed)
            if (!decodedText.isNullOrBlank()) {
                val converted = convertDecodedTextToUri(decodedText, customRemark.ifBlank { "AmneziaWG" })
                if (!converted.isNullOrBlank()) return converted
            }
        }
        if (isAmneziaJson(trimmed)) {
            val converted = parseAmneziaJsonToUri(trimmed, "AmneziaWG")
            if (!converted.isNullOrBlank()) return converted
        }
        if (trimmed.contains("[Interface]", ignoreCase = true) && trimmed.contains("[Peer]", ignoreCase = true)) {
            val converted = parseIniToUri(trimmed, "AmneziaWG")
            if (!converted.isNullOrBlank()) return converted
        }
        return trimmed
    }

    private fun decodeVpnUriPayload(vpnUri: String): String? {
        return try {
            val bodyPart = vpnUri.substringAfter("://").substringBefore("#").trim()
                .replace("\n", "").replace("\r", "").replace("\t", "").replace(" ", "")
            if (bodyPart.isEmpty()) return null
            val rawBytes = decodeBase64Flexible(bodyPart) ?: return null
            if (rawBytes.isEmpty()) return null
            val directStr = String(rawBytes, Charsets.UTF_8).trim()
            if (directStr.startsWith("{") || directStr.contains("[Interface]", ignoreCase = true)) {
                return directStr
            }
            if (rawBytes.size > 2 && rawBytes[0] == 0x1F.toByte() && rawBytes[1] == 0x8B.toByte()) {
                try {
                    GZIPInputStream(ByteArrayInputStream(rawBytes)).use { gis ->
                        val s = gis.bufferedReader(Charsets.UTF_8).readText().trim()
                        if (s.isNotEmpty()) return s
                    }
                } catch (_: Throwable) {}
            }
            if (rawBytes.size > 6) {
                inflateZlib(rawBytes, 4, rawBytes.size - 4, nowrap = false)?.let { return it }
                inflateZlib(rawBytes, 4, rawBytes.size - 4, nowrap = true)?.let { return it }
            }
            inflateZlib(rawBytes, 0, rawBytes.size, nowrap = false)?.let { return it }
            inflateZlib(rawBytes, 0, rawBytes.size, nowrap = true)?.let { return it }
            null
        } catch (_: Throwable) {
            null
        }
    }

    private fun decodeBase64Flexible(input: String): ByteArray? {
        val normalized = input.replace('-', '+').replace('_', '/').trimEnd('=')
        val padded = when (normalized.length % 4) {
            2 -> "$normalized=="
            3 -> "$normalized="
            else -> normalized
        }
        return try {
            Base64.decode(padded, Base64.NO_WRAP)
        } catch (_: Throwable) {
            try {
                Base64.decode(input, Base64.URL_SAFE or Base64.NO_WRAP)
            } catch (_: Throwable) {
                null
            }
        }
    }

    private fun inflateZlib(data: ByteArray, offset: Int, length: Int, nowrap: Boolean): String? {
        val inflater = Inflater(nowrap)
        return try {
            inflater.setInput(data, offset, length)
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            var loops = 0
            while (!inflater.finished() && loops < 512) {
                val count = inflater.inflate(buffer)
                if (count > 0) out.write(buffer, 0, count)
                else if (inflater.needsInput() || inflater.needsDictionary()) break
                loops++
            }
            val resultBytes = out.toByteArray()
            if (resultBytes.isEmpty()) null else String(resultBytes, Charsets.UTF_8).trim()
        } catch (_: Throwable) {
            null
        } finally {
            inflater.end()
        }
    }

    private fun convertDecodedTextToUri(decoded: String, defaultName: String): String? {
        val trimmed = decoded.trim()
        if (trimmed.startsWith("{")) return parseAmneziaJsonToUri(trimmed, defaultName)
        if (trimmed.contains("[Interface]", ignoreCase = true)) return parseIniToUri(trimmed, defaultName)
        if (trimmed.contains("://")) return trimmed
        return null
    }

    private fun parseAmneziaJsonToUri(jsonStr: String, defaultName: String): String? {
        return try {
            val root = JSONObject(jsonStr)
            val description = root.optString("description")
                .ifBlank { root.optString("name") }
                .ifBlank { defaultName }
            var hostName = root.optString("hostName", root.optString("server", "")).trim()
            var port = root.optString("port").trim().toIntOrNull() ?: root.optInt("port", 0)
            val params = mutableMapOf<String, String>()

            fun extractFromJsonObj(obj: JSONObject) {
                if (hostName.isBlank()) hostName = obj.optString("hostName", obj.optString("server", "")).trim()
                if (port <= 0) port = obj.optString("port").trim().toIntOrNull() ?: obj.optInt("port", 0)
                val keys = listOf(
                    "H1", "H2", "H3", "H4", "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4",
                    "h1", "h2", "h3", "h4", "jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
                    "I1", "I2", "I3", "I4", "I5", "i1", "i2", "i3", "i4", "i5",
                    "HeaderProtectionKey", "headerProtectionKey", "header_protection_key",
                    "ContentPaddingAddition", "contentPaddingAddition", "content_padding_addition",
                    "RekeyAfterTime", "rekeyAfterTime", "rekey_after_time",
                    "RekeyTimeout", "rekeyTimeout", "rekey_timeout",
                    "RejectAfterTime", "rejectAfterTime", "reject_after_time",
                    "KeepaliveTimeout", "keepaliveTimeout", "keepalive_timeout",
                    "MaxHandshakeAttempts", "maxHandshakeAttempts", "max_handshake_attempts",
                    "RandomTrailers", "randomTrailers", "random_trailers",
                    "DisableCookies", "disableCookies", "disable_cookies",
                    "PersistentKeepalive", "persistentKeepalive", "persistent_keepalive", "keepalive",
                    "client_priv_key", "server_pub_key", "psk_key", "client_ip", "mtu", "dns1", "dns2", "reserved"
                )
                for (k in keys) {
                    val v = obj.optString(k, "").trim()
                    if (v.isNotEmpty() && v != "null") params[k.lowercase()] = v
                }
            }

            val topConfigIni = root.optString("config", "").trim()
            if (topConfigIni.contains("[Interface]", ignoreCase = true)) {
                parseIniIntoMap(topConfigIni, params)
            }
            extractFromJsonObj(root)

            val containers = root.optJSONArray("containers")
            if (containers != null) {
                for (i in 0 until containers.length()) {
                    val cObj = containers.optJSONObject(i) ?: continue
                    val inner = cObj.optJSONObject("awg")
                        ?: cObj.optJSONObject("amnezia-awg")
                        ?: cObj.optJSONObject("amnezia-awg2")
                        ?: cObj.optJSONObject("amnezia-awg3")
                        ?: cObj.optJSONObject("amnezia-awg31")
                        ?: cObj.optJSONObject("wireguard")
                        ?: cObj
                    val lastCfgStr = inner.optString("last_config", "").trim()
                    if (lastCfgStr.isNotEmpty()) {
                        if (lastCfgStr.startsWith("{")) {
                            val lastCfgJson = JSONObject(lastCfgStr)
                            val embeddedIni = lastCfgJson.optString("config", "").trim()
                            if (embeddedIni.contains("[Interface]", ignoreCase = true)) {
                                parseIniIntoMap(embeddedIni, params)
                            }
                            extractFromJsonObj(lastCfgJson)
                        } else if (lastCfgStr.contains("[Interface]", ignoreCase = true)) {
                            parseIniIntoMap(lastCfgStr, params)
                        }
                    }
                    extractFromJsonObj(inner)
                }
            }

            val endpoint = params["endpoint"] ?: ""
            if (endpoint.isNotBlank()) {
                val epHost = endpoint.substringBeforeLast(":").trim().removeSurrounding("[", "]")
                val epPort = endpoint.substringAfterLast(":", "").trim().toIntOrNull() ?: 0
                if (hostName.isBlank() && epHost.isNotBlank()) hostName = epHost
                if (port <= 0 && epPort > 0) port = epPort
            }
            if (port <= 0) port = 51820

            val privKey = (params["privatekey"] ?: params["client_priv_key"] ?: "").trim()
            val pubKey = (params["publickey"] ?: params["server_pub_key"] ?: "").trim()
            val psk = (params["presharedkey"] ?: params["psk_key"] ?: params["psk"] ?: "").trim()
            val reserved = (params["reserved"] ?: "").trim()
            val address = (params["address"] ?: params["client_ip"] ?: "10.8.1.2/32")
                .split(",")
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("$") }
                .joinToString(",")
                .ifBlank { "10.8.1.2/32" }
            val mtu = (params["mtu"] ?: "1360").trim()
            val rawDns = (params["dns1"] ?: params["dns"] ?: "1.1.1.1")
                .replace("\$PRIMARY_DNS", "1.1.1.1")
                .replace("\$SECONDARY_DNS", "1.0.0.1")
                .split(",")
                .map { it.trim() }
                .firstOrNull { it.isNotEmpty() && !it.startsWith("$") } ?: "1.1.1.1"

            if (hostName.isBlank() || privKey.isBlank() || pubKey.isBlank()) return null

            buildCanonicalAwgUri(
                name = description,
                server = hostName,
                port = port,
                privateKey = privKey,
                publicKey = pubKey,
                psk = psk,
                reserved = reserved,
                address = address,
                dns = rawDns,
                mtu = mtu,
                keepAlive = params["persistentkeepalive"] ?: params["persistent_keepalive"] ?: params["keepalive"] ?: "",
                jc = params["jc"] ?: "4",
                jmin = params["jmin"] ?: "40",
                jmax = params["jmax"] ?: "70",
                s1 = params["s1"] ?: "0",
                s2 = params["s2"] ?: "0",
                s3 = params["s3"] ?: "0",
                s4 = params["s4"] ?: "0",
                h1 = params["h1"] ?: "1",
                h2 = params["h2"] ?: "2",
                h3 = params["h3"] ?: "3",
                h4 = params["h4"] ?: "4",
                i1 = params["i1"] ?: "",
                i2 = params["i2"] ?: "",
                i3 = params["i3"] ?: "",
                i4 = params["i4"] ?: "",
                i5 = params["i5"] ?: "",
                hpk = params["headerprotectionkey"] ?: params["header_protection_key"] ?: params["hpk"] ?: "",
                rt = params["randomtrailers"] ?: params["random_trailers"] ?: params["rt"] ?: "",
                cpa = params["contentpaddingaddition"] ?: params["content_padding_addition"] ?: params["cpa"] ?: "",
                rat = params["rekeyaftertime"] ?: params["rekey_after_time"] ?: params["rat"] ?: "",
                rto = params["rekeytimeout"] ?: params["rekey_timeout"] ?: params["rto"] ?: "",
                rjt = params["rejectaftertime"] ?: params["reject_after_time"] ?: params["rjt"] ?: "",
                kat = params["keepalivetimeout"] ?: params["keepalive_timeout"] ?: params["kat"] ?: "",
                mha = params["maxhandshakeattempts"] ?: params["max_handshake_attempts"] ?: params["mha"] ?: "",
                dc = params["disablecookies"] ?: params["disable_cookies"] ?: params["dc"] ?: ""
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun parseIniToUri(iniText: String, defaultName: String): String? {
        val params = mutableMapOf<String, String>()
        parseIniIntoMap(iniText, params)
        val endpoint = params["endpoint"] ?: return null
        val server = endpoint.substringBeforeLast(":").trim().removeSurrounding("[", "]")
        val port = endpoint.substringAfterLast(":", "51820").trim().toIntOrNull() ?: 51820
        val privKey = params["privatekey"] ?: return null
        val pubKey = params["publickey"] ?: return null
        val psk = params["presharedkey"] ?: params["psk"] ?: ""
        val reserved = params["reserved"] ?: ""
        val address = (params["address"] ?: "10.8.1.2/32")
            .split(",").map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("$") }.joinToString(",")
            .ifBlank { "10.8.1.2/32" }
        val dns = (params["dns"] ?: "1.1.1.1")
            .replace("\$PRIMARY_DNS", "1.1.1.1")
            .replace("\$SECONDARY_DNS", "1.0.0.1")
            .split(",").firstOrNull()?.trim() ?: "1.1.1.1"
        val mtu = params["mtu"] ?: "1360"
        val keepAlive = params["persistentkeepalive"] ?: params["keepalive"] ?: ""
        val hasAwgParams = listOf(
            "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
            "i1", "i2", "i3", "i4", "i5",
            "headerprotectionkey", "header_protection_key", "randomtrailers", "random_trailers",
            "contentpaddingaddition", "content_padding_addition", "disablecookies", "disable_cookies",
            "rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts"
        ).any { params.containsKey(it) }
        val name = params["name"] ?: if (hasAwgParams) "$defaultName ($server)" else "WireGuard ($server)"
        if (!hasAwgParams) {
            val sb = StringBuilder()
            sb.append("wireguard://")
            sb.append(urlEncodeStrict(privKey))
            sb.append("@")
            sb.append(if (server.contains(":") && !server.startsWith("[")) "[$server]" else server)
            sb.append(":").append(port)
            sb.append("?publickey=").append(urlEncodeStrict(pubKey))
            if (psk.isNotBlank()) sb.append("&presharedkey=").append(urlEncodeStrict(psk))
            if (reserved.isNotBlank()) sb.append("&reserved=").append(urlEncodeStrict(reserved))
            sb.append("&address=").append(urlEncodeStrict(address))
            sb.append("&mtu=").append(urlEncodeStrict(mtu))
            if (keepAlive.isNotBlank()) sb.append("&keepalive=").append(urlEncodeStrict(keepAlive))
            sb.append("#").append(urlEncodeStrict(name))
            return sb.toString()
        }
        return buildCanonicalAwgUri(
            name = name,
            server = server,
            port = port,
            privateKey = privKey,
            publicKey = pubKey,
            psk = psk,
            reserved = reserved,
            address = address,
            dns = dns,
            mtu = mtu,
            keepAlive = keepAlive,
            jc = params["jc"] ?: "4",
            jmin = params["jmin"] ?: "40",
            jmax = params["jmax"] ?: "70",
            s1 = params["s1"] ?: "0",
            s2 = params["s2"] ?: "0",
            s3 = params["s3"] ?: "0",
            s4 = params["s4"] ?: "0",
            h1 = params["h1"] ?: "1",
            h2 = params["h2"] ?: "2",
            h3 = params["h3"] ?: "3",
            h4 = params["h4"] ?: "4",
            i1 = params["i1"] ?: "",
            i2 = params["i2"] ?: "",
            i3 = params["i3"] ?: "",
            i4 = params["i4"] ?: "",
            i5 = params["i5"] ?: "",
            hpk = params["headerprotectionkey"] ?: params["header_protection_key"] ?: params["hpk"] ?: "",
            rt = params["randomtrailers"] ?: params["random_trailers"] ?: params["rt"] ?: "",
            cpa = params["contentpaddingaddition"] ?: params["content_padding_addition"] ?: "",
            rat = params["rekeyaftertime"] ?: "",
            rto = params["rekeytimeout"] ?: "",
            rjt = params["rejectaftertime"] ?: "",
            kat = params["keepalivetimeout"] ?: "",
            mha = params["maxhandshakeattempts"] ?: "",
            dc = params["disablecookies"] ?: params["disable_cookies"] ?: ""
        )
    }

    private fun parseIniIntoMap(iniText: String, outMap: MutableMap<String, String>) {
        iniText.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            if (line.startsWith("#") && line.length > 1 && !outMap.containsKey("name")) {
                outMap["name"] = line.removePrefix("#").trim()
            }
            if (line.isNotEmpty() && !line.startsWith("#") && !line.startsWith(";") && !line.startsWith("[") && line.contains("=")) {
                val eqIdx = line.indexOf('=')
                val key = line.substring(0, eqIdx).trim().lowercase()
                val value = line.substring(eqIdx + 1).substringBefore(" #").substringBefore("\t#").trim()
                if (key.isNotEmpty() && value.isNotEmpty()) {
                    outMap[key] = value
                }
            }
        }
    }

    private fun buildCanonicalAwgUri(
        name: String,
        server: String,
        port: Int,
        privateKey: String,
        publicKey: String,
        psk: String,
        reserved: String,
        address: String,
        dns: String,
        mtu: String,
        keepAlive: String = "",
        jc: String,
        jmin: String,
        jmax: String,
        s1: String,
        s2: String,
        s3: String,
        s4: String,
        h1: String,
        h2: String,
        h3: String,
        h4: String,
        i1: String = "",
        i2: String = "",
        i3: String = "",
        i4: String = "",
        i5: String = "",
        hpk: String = "",
        rt: String = "",
        cpa: String = "",
        rat: String = "",
        rto: String = "",
        rjt: String = "",
        kat: String = "",
        mha: String = "",
        dc: String = ""
    ): String {
        val sb = StringBuilder()
        sb.append("amneziawg://")
        sb.append(urlEncodeStrict(privateKey))
        sb.append("@")
        sb.append(if (server.contains(":") && !server.startsWith("[")) "[$server]" else server)
        sb.append(":").append(port)
        sb.append("?publickey=").append(urlEncodeStrict(publicKey))
        if (psk.isNotBlank()) sb.append("&presharedkey=").append(urlEncodeStrict(psk))
        if (reserved.isNotBlank()) sb.append("&reserved=").append(urlEncodeStrict(reserved))
        sb.append("&address=").append(urlEncodeStrict(address))
        sb.append("&dns=").append(urlEncodeStrict(dns))
        sb.append("&mtu=").append(urlEncodeStrict(mtu))
        if (keepAlive.isNotBlank()) sb.append("&keepalive=").append(urlEncodeStrict(keepAlive))
        sb.append("&jc=").append(urlEncodeStrict(jc))
        sb.append("&jmin=").append(urlEncodeStrict(jmin))
        sb.append("&jmax=").append(urlEncodeStrict(jmax))
        sb.append("&s1=").append(urlEncodeStrict(s1))
        sb.append("&s2=").append(urlEncodeStrict(s2))
        if (s3 != "0" && s3.isNotBlank()) sb.append("&s3=").append(urlEncodeStrict(s3))
        if (s4 != "0" && s4.isNotBlank()) sb.append("&s4=").append(urlEncodeStrict(s4))
        sb.append("&h1=").append(urlEncodeStrict(h1))
        sb.append("&h2=").append(urlEncodeStrict(h2))
        sb.append("&h3=").append(urlEncodeStrict(h3))
        sb.append("&h4=").append(urlEncodeStrict(h4))
        if (i1.isNotBlank()) sb.append("&i1=").append(urlEncodeStrict(i1))
        if (i2.isNotBlank()) sb.append("&i2=").append(urlEncodeStrict(i2))
        if (i3.isNotBlank()) sb.append("&i3=").append(urlEncodeStrict(i3))
        if (i4.isNotBlank()) sb.append("&i4=").append(urlEncodeStrict(i4))
        if (i5.isNotBlank()) sb.append("&i5=").append(urlEncodeStrict(i5))
        if (hpk.isNotBlank()) sb.append("&hpk=").append(urlEncodeStrict(hpk))
        if (rt.equals("on", true) || rt == "1" || rt.equals("true", true)) sb.append("&rt=1")
        if (cpa.isNotBlank()) sb.append("&cpa=").append(urlEncodeStrict(cpa))
        if (rat.isNotBlank()) sb.append("&rat=").append(urlEncodeStrict(rat))
        if (rto.isNotBlank()) sb.append("&rto=").append(urlEncodeStrict(rto))
        if (rjt.isNotBlank()) sb.append("&rjt=").append(urlEncodeStrict(rjt))
        if (kat.isNotBlank()) sb.append("&kat=").append(urlEncodeStrict(kat))
        if (mha.isNotBlank()) sb.append("&mha=").append(urlEncodeStrict(mha))
        if (dc.equals("on", true) || dc == "1" || dc.equals("true", true)) sb.append("&dc=1")
        sb.append("#").append(urlEncodeStrict(name).replace("+", "%20"))
        return sb.toString()
    }

    fun exportToAwgConf(parsed: ParsedConfig): String {
        val addr = parsed.wgLocalAddress.ifBlank { "10.8.1.2/32" }
        val h1Str = if (parsed.awgH1Max > parsed.awgH1) "${parsed.awgH1}-${parsed.awgH1Max}" else "${parsed.awgH1}"
        val h2Str = if (parsed.awgH2Max > parsed.awgH2) "${parsed.awgH2}-${parsed.awgH2Max}" else "${parsed.awgH2}"
        val h3Str = if (parsed.awgH3Max > parsed.awgH3) "${parsed.awgH3}-${parsed.awgH3Max}" else "${parsed.awgH3}"
        val h4Str = if (parsed.awgH4Max > parsed.awgH4) "${parsed.awgH4}-${parsed.awgH4Max}" else "${parsed.awgH4}"
        val kaStr = parsed.awgPersistentKeepaliveRange.trim().ifBlank { parsed.wgKeepAlive.coerceIn(5, 300).toString() }
        return buildString {
            appendLine("# ${parsed.name.ifBlank { "AmneziaWG" }}")
            appendLine("[Interface]")
            appendLine("PrivateKey = ${parsed.uuid.trim()}")
            appendLine("Address = $addr")
            appendLine("DNS = 1.1.1.1, 1.0.0.1")
            appendLine("MTU = ${parsed.wgMtu.coerceIn(1280, 1420)}")
            appendLine("Jc = ${parsed.awgJc}")
            appendLine("Jmin = ${parsed.awgJmin}")
            appendLine("Jmax = ${parsed.awgJmax}")
            appendLine("S1 = ${parsed.awgS1}")
            appendLine("S2 = ${parsed.awgS2}")
            if (parsed.awgS3 > 0) appendLine("S3 = ${parsed.awgS3}")
            if (parsed.awgS4 > 0) appendLine("S4 = ${parsed.awgS4}")
            appendLine("H1 = $h1Str")
            appendLine("H2 = $h2Str")
            appendLine("H3 = $h3Str")
            appendLine("H4 = $h4Str")
            if (parsed.awgI1.isNotBlank()) appendLine("I1 = ${parsed.awgI1}")
            if (parsed.awgI2.isNotBlank()) appendLine("I2 = ${parsed.awgI2}")
            if (parsed.awgI3.isNotBlank()) appendLine("I3 = ${parsed.awgI3}")
            if (parsed.awgI4.isNotBlank()) appendLine("I4 = ${parsed.awgI4}")
            if (parsed.awgI5.isNotBlank()) appendLine("I5 = ${parsed.awgI5}")
            if (parsed.awgHeaderProtectionKey.isNotBlank()) appendLine("HeaderProtectionKey = ${parsed.awgHeaderProtectionKey}")
            if (parsed.awgContentPaddingAddition.isNotBlank()) appendLine("ContentPaddingAddition = ${parsed.awgContentPaddingAddition}")
            if (parsed.awgRekeyAfterTime.isNotBlank()) appendLine("RekeyAfterTime = ${parsed.awgRekeyAfterTime}")
            if (parsed.awgRekeyTimeout.isNotBlank()) appendLine("RekeyTimeout = ${parsed.awgRekeyTimeout}")
            if (parsed.awgRejectAfterTime.isNotBlank()) appendLine("RejectAfterTime = ${parsed.awgRejectAfterTime}")
            if (parsed.awgKeepaliveTimeout.isNotBlank()) appendLine("KeepaliveTimeout = ${parsed.awgKeepaliveTimeout}")
            if (parsed.awgMaxHandshakeAttempts.isNotBlank()) appendLine("MaxHandshakeAttempts = ${parsed.awgMaxHandshakeAttempts}")
            if (parsed.awgRandomTrailers) appendLine("RandomTrailers = on")
            if (parsed.awgDisableCookies) appendLine("DisableCookies = on")
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = ${parsed.publicKey.trim()}")
            if (parsed.wgPresharedKey.isNotBlank()) {
                appendLine("PresharedKey = ${parsed.wgPresharedKey.trim()}")
            }
            appendLine("AllowedIPs = 0.0.0.0/0")
            appendLine("Endpoint = ${parsed.server.trim()}:${parsed.port}")
            appendLine("PersistentKeepalive = $kaStr")
        }.trim()
    }

    fun encodeToOfficialVpnUri(parsed: ParsedConfig): String {
        return try {
            val confText = exportToAwgConf(parsed)
            val h1Str = if (parsed.awgH1Max > parsed.awgH1) "${parsed.awgH1}-${parsed.awgH1Max}" else "${parsed.awgH1}"
            val h2Str = if (parsed.awgH2Max > parsed.awgH2) "${parsed.awgH2}-${parsed.awgH2Max}" else "${parsed.awgH2}"
            val h3Str = if (parsed.awgH3Max > parsed.awgH3) "${parsed.awgH3}-${parsed.awgH3Max}" else "${parsed.awgH3}"
            val h4Str = if (parsed.awgH4Max > parsed.awgH4) "${parsed.awgH4}-${parsed.awgH4Max}" else "${parsed.awgH4}"
            val isV3 = parsed.awgHeaderProtectionKey.isNotBlank() ||
                parsed.awgRandomTrailers ||
                parsed.awgDisableCookies ||
                parsed.awgContentPaddingAddition.isNotBlank()
            val containerKey = if (isV3 || parsed.awgS3 > 0 || parsed.awgS4 > 0 || parsed.awgI1.isNotBlank()) "amnezia-awg2" else "amnezia-awg"
            val lastConfigObj = JSONObject().apply {
                put("H1", h1Str)
                put("H2", h2Str)
                put("H3", h3Str)
                put("H4", h4Str)
                put("Jc", parsed.awgJc.toString())
                put("Jmin", parsed.awgJmin.toString())
                put("Jmax", parsed.awgJmax.toString())
                put("S1", parsed.awgS1.toString())
                put("S2", parsed.awgS2.toString())
                if (parsed.awgS3 > 0) put("S3", parsed.awgS3.toString())
                if (parsed.awgS4 > 0) put("S4", parsed.awgS4.toString())
                if (parsed.awgI1.isNotBlank()) put("I1", parsed.awgI1)
                if (parsed.awgI2.isNotBlank()) put("I2", parsed.awgI2)
                if (parsed.awgI3.isNotBlank()) put("I3", parsed.awgI3)
                if (parsed.awgI4.isNotBlank()) put("I4", parsed.awgI4)
                if (parsed.awgI5.isNotBlank()) put("I5", parsed.awgI5)
                if (parsed.awgHeaderProtectionKey.isNotBlank()) put("HeaderProtectionKey", parsed.awgHeaderProtectionKey)
                if (parsed.awgContentPaddingAddition.isNotBlank()) put("ContentPaddingAddition", parsed.awgContentPaddingAddition)
                if (parsed.awgRekeyAfterTime.isNotBlank()) put("RekeyAfterTime", parsed.awgRekeyAfterTime)
                if (parsed.awgRekeyTimeout.isNotBlank()) put("RekeyTimeout", parsed.awgRekeyTimeout)
                if (parsed.awgRejectAfterTime.isNotBlank()) put("RejectAfterTime", parsed.awgRejectAfterTime)
                if (parsed.awgKeepaliveTimeout.isNotBlank()) put("KeepaliveTimeout", parsed.awgKeepaliveTimeout)
                if (parsed.awgMaxHandshakeAttempts.isNotBlank()) put("MaxHandshakeAttempts", parsed.awgMaxHandshakeAttempts)
                if (parsed.awgRandomTrailers) put("RandomTrailers", "on")
                if (parsed.awgDisableCookies) put("DisableCookies", "on")
                put("client_ip", parsed.wgLocalAddress.substringBefore("/").trim().ifBlank { "10.8.1.2" })
                put("client_priv_key", parsed.uuid.trim())
                put("server_pub_key", parsed.publicKey.trim())
                if (parsed.wgPresharedKey.isNotBlank()) put("psk_key", parsed.wgPresharedKey.trim())
                put("config", confText)
                put("hostName", parsed.server.trim())
                put("port", parsed.port)
                put("mtu", parsed.wgMtu.toString())
            }
            val awgInner = JSONObject().apply {
                put("H1", h1Str)
                put("H2", h2Str)
                put("H3", h3Str)
                put("H4", h4Str)
                put("Jc", parsed.awgJc.toString())
                put("Jmin", parsed.awgJmin.toString())
                put("Jmax", parsed.awgJmax.toString())
                put("S1", parsed.awgS1.toString())
                put("S2", parsed.awgS2.toString())
                if (parsed.awgS3 > 0) put("S3", parsed.awgS3.toString())
                if (parsed.awgS4 > 0) put("S4", parsed.awgS4.toString())
                if (parsed.awgI1.isNotBlank()) put("I1", parsed.awgI1)
                if (parsed.awgHeaderProtectionKey.isNotBlank()) put("HeaderProtectionKey", parsed.awgHeaderProtectionKey)
                if (parsed.awgContentPaddingAddition.isNotBlank()) put("ContentPaddingAddition", parsed.awgContentPaddingAddition)
                if (parsed.awgRandomTrailers) put("RandomTrailers", "on")
                if (parsed.awgDisableCookies) put("DisableCookies", "on")
                put("port", parsed.port.toString())
                put("transport_proto", "udp")
                put("last_config", lastConfigObj.toString(2))
            }
            val containerObj = JSONObject().apply {
                put("container", containerKey)
                put("awg", awgInner)
            }
            val root = JSONObject().apply {
                put("containers", JSONArray().put(containerObj))
                put("defaultContainer", containerKey)
                put("description", parsed.name.ifBlank { "AmneziaWG (${parsed.server})" })
                put("dns1", "1.1.1.1")
                put("dns2", "1.0.0.1")
                put("hostName", parsed.server.trim())
            }
            val rawBytes = root.toString().toByteArray(Charsets.UTF_8)
            val deflater = Deflater(Deflater.BEST_COMPRESSION, false)
            deflater.setInput(rawBytes)
            deflater.finish()
            val bos = ByteArrayOutputStream(rawBytes.size)
            val buf = ByteArray(4096)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n > 0) bos.write(buf, 0, n) else break
            }
            deflater.end()
            val compressed = bos.toByteArray()
            val qtPayload = ByteBuffer.allocate(4 + compressed.size).order(ByteOrder.BIG_ENDIAN)
                .putInt(rawBytes.size)
                .put(compressed)
                .array()
            val b64 = Base64.encodeToString(qtPayload, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
            "vpn://$b64"
        } catch (_: Throwable) {
            parsed.toRawConfig()
        }
    }

    @JvmOverloads
    fun generatePersonalServerAwgSetup(
        vpsHost: String,
        sshPort: Int = 22,
        awgPort: Int = 51820,
        useRandomHeaders: Boolean = true,
        awgMode: Int = if (useRandomHeaders) 3 else 1
    ): AmneziaPersonalServerSetup {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val cleanHost = vpsHost.trim().removeSurrounding("[", "]").ifBlank { "YOUR_SERVER_IP" }
        val validSshPort = sshPort.takeIf { it in 1..65535 } ?: 22
        val validAwgPort = awgPort.takeIf { it in 1..65535 } ?: (20000 + secureRandom.nextInt(35000))

        var sshBanner = ""
        if (cleanHost != "YOUR_SERVER_IP") {
            var sock: Socket? = null
            try {
                sock = Socket()
                sock.connect(InetSocketAddress(cleanHost, validSshPort), 2200)
                sock.soTimeout = 1500
                val line = sock.getInputStream().bufferedReader().readLine()?.trim().orEmpty()
                if (line.startsWith("SSH-", true)) {
                    sshBanner = line
                }
            } catch (_: Throwable) {
            } finally {
                try { sock?.close() } catch (_: Throwable) {}
            }
        }

        val (clientPriv, clientPub) = AetherBridge.generateKeyPairBase64()
        val (serverPriv, serverPub) = AetherBridge.generateKeyPairBase64()
        val pskBytes = ByteArray(32).also { secureRandom.nextBytes(it) }
        val pskB64 = Base64.encodeToString(pskBytes, Base64.NO_WRAP)

        val isAwg3 = awgMode >= 3
        val jc = 4 + secureRandom.nextInt(4)
        val jmin = 40
        val jmax = 80
        // Equal S1..S4 >= 12 is recommended for AWG 3.1 (HeaderProtectionKey + RandomTrailers)
        val equalPad3 = 16 + secureRandom.nextInt(25)
        val s1 = if (isAwg3) equalPad3 else (15 + secureRandom.nextInt(95))
        var s2 = if (isAwg3) equalPad3 else (15 + secureRandom.nextInt(95))
        if (!isAwg3 && s1 + 56 == s2) s2 += 7
        val s3 = if (isAwg3) equalPad3 else 0
        val s4 = if (isAwg3) equalPad3 else 0

        // Per official Amnezia 3.x docs: leave H1..H4 = 1..4 when HeaderProtectionKey is active
        val h1 = if (!isAwg3 && awgMode == 2 && useRandomHeaders) (100_000_000L + secureRandom.nextInt(1_800_000_000)) else 1L
        val h2 = if (!isAwg3 && awgMode == 2 && useRandomHeaders) (100_000_000L + secureRandom.nextInt(1_800_000_000)) else 2L
        val h3 = if (!isAwg3 && awgMode == 2 && useRandomHeaders) (100_000_000L + secureRandom.nextInt(1_800_000_000)) else 3L
        val h4 = if (!isAwg3 && awgMode == 2 && useRandomHeaders) (100_000_000L + secureRandom.nextInt(1_800_000_000)) else 4L

        val hpk = if (isAwg3) generateHeaderProtectionKeyBase64() else ""
        val i1 = if (isAwg3) "<b 0xc000000001><r 64><t>" else ""
        val cpa = if (isAwg3) "16-64" else ""
        val rat = if (isAwg3) "100-120" else ""
        val kat = if (isAwg3) "5-15" else ""

        val serverWgConf = buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = $serverPriv")
            appendLine("Address = 10.8.1.1/24")
            appendLine("ListenPort = $validAwgPort")
            appendLine("Jc = $jc")
            appendLine("Jmin = $jmin")
            appendLine("Jmax = $jmax")
            appendLine("S1 = $s1")
            appendLine("S2 = $s2")
            if (s3 > 0) appendLine("S3 = $s3")
            if (s4 > 0) appendLine("S4 = $s4")
            appendLine("H1 = $h1")
            appendLine("H2 = $h2")
            appendLine("H3 = $h3")
            appendLine("H4 = $h4")
            if (i1.isNotBlank()) appendLine("I1 = $i1")
            if (hpk.isNotBlank()) appendLine("HeaderProtectionKey = $hpk")
            if (cpa.isNotBlank()) appendLine("ContentPaddingAddition = $cpa")
            if (rat.isNotBlank()) appendLine("RekeyAfterTime = $rat")
            if (kat.isNotBlank()) appendLine("KeepaliveTimeout = $kat")
            if (isAwg3) {
                appendLine("RandomTrailers = on")
                appendLine("DisableCookies = on")
            }
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = $clientPub")
            appendLine("PresharedKey = $pskB64")
            appendLine("AllowedIPs = 10.8.1.2/32")
        }.trim()

        val bashScript = if (isAwg3) {
            """
set -e
export DEBIAN_FRONTEND=noninteractive
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker || true
docker rm -f amnezia-awg >/dev/null 2>&1 || true
mkdir -p /opt/amnezia/awg /opt/amnezia/awg3-build
cat << 'EOF' > /opt/amnezia/awg/wg0.conf
$serverWgConf
EOF
chmod 600 /opt/amnezia/awg/wg0.conf
if ! docker image inspect kpc-amneziawg3:latest >/dev/null 2>&1; then
cat << 'DFEOF' > /opt/amnezia/awg3-build/Dockerfile
FROM golang:alpine AS builder
RUN apk add --no-cache git make gcc musl-dev linux-headers
RUN git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-go /src/go && \
    cd /src/go && go build -o /usr/local/bin/amneziawg-go .
RUN git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-tools /src/tools && \
    make -C /src/tools/src && install -m 0755 /src/tools/src/wg /usr/local/bin/awg
FROM alpine:latest
RUN apk add --no-cache iproute2 iptables ca-certificates
COPY --from=builder /usr/local/bin/amneziawg-go /usr/local/bin/amneziawg-go
COPY --from=builder /usr/local/bin/awg /usr/local/bin/awg
DFEOF
docker build -t kpc-amneziawg3:latest /opt/amnezia/awg3-build
fi
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
docker run -d --name amnezia-awg --restart always --privileged --cap-add=NET_ADMIN --cap-add=SYS_MODULE --device=/dev/net/tun:/dev/net/tun -p $validAwgPort:$validAwgPort/udp -v /opt/amnezia/awg:/etc/amnezia/amneziawg kpc-amneziawg3:latest sh -c 'grep -v -E "^(Address|DNS|MTU)" /etc/amnezia/amneziawg/wg0.conf > /tmp/wg0_clean.conf && rm -f /var/run/amneziawg/wg0.sock && (amneziawg-go wg0 || true) && sleep 1 && awg setconf wg0 /tmp/wg0_clean.conf && (ip addr add 10.8.1.1/24 dev wg0 2>/dev/null || true) && ip link set mtu 1280 up dev wg0 && iptables -t nat -C POSTROUTING -s 10.8.1.0/24 -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s 10.8.1.0/24 -j MASQUERADE && iptables -C FORWARD -i wg0 -j ACCEPT 2>/dev/null || iptables -A FORWARD -i wg0 -j ACCEPT && iptables -C FORWARD -o wg0 -j ACCEPT 2>/dev/null || iptables -A FORWARD -o wg0 -j ACCEPT && tail -f /dev/null'
sleep 2
docker exec amnezia-awg sh -c 'awg show wg0 2>/dev/null || true'
echo "✅ KeepConnect AmneziaWG 3.1 Server is RUNNING on UDP port $validAwgPort!"
""".trimIndent()
        } else {
            """
set -e
export DEBIAN_FRONTEND=noninteractive
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker || true
docker rm -f amnezia-awg >/dev/null 2>&1 || true
mkdir -p /opt/amnezia/awg
cat << 'EOF' > /opt/amnezia/awg/wg0.conf
$serverWgConf
EOF
chmod 600 /opt/amnezia/awg/wg0.conf
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
docker run -d --name amnezia-awg --restart always --privileged --cap-add=NET_ADMIN --cap-add=SYS_MODULE --device=/dev/net/tun:/dev/net/tun -p $validAwgPort:$validAwgPort/udp -v /opt/amnezia/awg:/etc/amnezia/amneziawg amneziavpn/amnezia-wg:latest sh -c 'grep -v -E "^(Address|DNS|MTU)" /etc/amnezia/amneziawg/wg0.conf > /tmp/wg0_clean.conf && (amneziawg-go wg0 || true) && sleep 1 && (awg setconf wg0 /tmp/wg0_clean.conf || wg setconf wg0 /tmp/wg0_clean.conf) && ip addr add 10.8.1.1/24 dev wg0 2>/dev/null || true && ip link set mtu 1360 up dev wg0 && iptables -t nat -A POSTROUTING -s 10.8.1.0/24 -j MASQUERADE && iptables -A FORWARD -i wg0 -j ACCEPT && iptables -A FORWARD -o wg0 -j ACCEPT && tail -f /dev/null'
sleep 2
docker exec amnezia-awg sh -c 'awg show wg0 2>/dev/null || wg show wg0 2>/dev/null || true'
echo "✅ KeepConnect AmneziaWG Server is RUNNING on UDP port $validAwgPort!"
""".trimIndent()
        }
        val encodedScript = Base64.encodeToString(bashScript.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        val oneLiner = "echo '$encodedScript' | base64 -d | (if [ \"\$(id -u)\" -eq 0 ]; then bash; else sudo bash; fi)"

        val bannerNote = if (sshBanner.isNotBlank()) {
            if (isFa) "• سرور در دسترس است ($sshBanner)" else "• Server reachable ($sshBanner)"
        } else if (cleanHost != "YOUR_SERVER_IP") {
            if (isFa) "• پروفایل سرور و کلاینت برای $cleanHost:$validAwgPort ساخته شد" else "• Generated profile for $cleanHost:$validAwgPort"
        } else {
            if (isFa) "• کلیدها و اسکریپت نصب سرور شخصی آماده شد" else "• Keys & personal server installer ready"
        }

        val verLabel = if (isAwg3) "AmneziaWG 3.1" else "AmneziaWG"
        val msg = if (isFa) {
            "✓ کانفیگ اختصاصی $verLabel در برنامه تنظیم شد $bannerNote • دستور نصب یک‌خطی را در SSH سرور اجرا کنید."
        } else {
            "✓ $verLabel client configured $bannerNote • Run the 1-line install command on your VPS SSH."
        }

        return AmneziaPersonalServerSetup(
            serverHost = cleanHost,
            serverPort = validAwgPort,
            sshPort = validSshPort,
            sshBanner = sshBanner,
            clientPrivateKey = clientPriv,
            clientPublicKey = clientPub,
            serverPrivateKey = serverPriv,
            serverPublicKey = serverPub,
            presharedKey = pskB64,
            clientTunnelIp = "10.8.1.2/32",
            jc = jc,
            jmin = jmin,
            jmax = jmax,
            s1 = s1,
            s2 = s2,
            h1 = h1,
            h2 = h2,
            h3 = h3,
            h4 = h4,
            oneLineInstallCommand = oneLiner,
            rawBashScript = bashScript,
            sshInstalled = false,
            statusMessage = msg,
            s3 = s3,
            s4 = s4,
            i1 = i1,
            headerProtectionKey = hpk,
            contentPaddingAddition = cpa,
            randomTrailers = isAwg3,
            disableCookies = isAwg3,
            rekeyAfterTime = rat,
            keepaliveTimeout = kat,
            awgVersion = if (isAwg3) 3 else awgMode
        )
    }

    @JvmOverloads
    fun installAmneziaOnPersonalServerViaSsh(
        vpsHost: String,
        rootPassword: String,
        awgPort: Int = 51820,
        sshPort: Int = 22,
        useRandomHeaders: Boolean = true,
        awgMode: Int = if (useRandomHeaders) 3 else 1,
        onProgress: (String) -> Unit = {}
    ): AmneziaPersonalServerSetup {
        val isFa = com.example.vpnclient.ui.AppTheme.isFa
        val baseSetup = generatePersonalServerAwgSetup(vpsHost, sshPort, awgPort, useRandomHeaders, awgMode)
        val cleanHost = baseSetup.serverHost
        val safeHostRx = Regex("^[A-Za-z0-9._:\\-]{1,253}$")
        if (cleanHost == "YOUR_SERVER_IP" || cleanHost.isBlank() || !safeHostRx.matches(cleanHost)) {
            return baseSetup.copy(
                sshInstalled = false,
                statusMessage = if (isFa) "✗ آی‌پی یا دامنه سرور نامعتبر است" else "✗ Invalid Server IP or Domain"
            )
        }
        if (rootPassword.isBlank()) {
            return baseSetup.copy(
                sshInstalled = false,
                statusMessage = if (isFa) "✗ لطفاً پسورد Root سرور را وارد کنید" else "✗ Please enter Server Root Password"
            )
        }
        var session: com.jcraft.jsch.Session? = null
        var channel: com.jcraft.jsch.ChannelExec? = null
        return try {
            onProgress(if (isFa) "⏳ در حال اتصال SSH به root@$cleanHost:$sshPort..." else "⏳ Connecting SSH to root@$cleanHost:$sshPort...")
            val jsch = com.jcraft.jsch.JSch()
            session = jsch.getSession("root", cleanHost, baseSetup.sshPort)
            session.setPassword(rootPassword)
            com.example.vpnclient.core.SshTofuHelper.configurePreAuthTofu(jsch, session) { fp ->
                onProgress("SSH TOFU trusted key: $fp")
            }
            session.connect(15000)

            val verTag = if (baseSetup.awgVersion >= 3) "AmneziaWG 3.1" else "AmneziaWG"
            onProgress(if (isFa) "⏳ اتصال SSH برقرار شد؛ در حال نصب Docker و $verTag روی پورت ${baseSetup.serverPort}..." else "⏳ SSH connected; installing $verTag on UDP ${baseSetup.serverPort}...")
            val remoteCmd = "if command -v ufw >/dev/null 2>&1; then ufw allow ${baseSetup.serverPort}/udp >/dev/null 2>&1 || true; fi; bash -s"
            channel = session.openChannel("exec") as com.jcraft.jsch.ChannelExec
            channel.setCommand(remoteCmd)
            val scriptBody = baseSetup.rawBashScript.ifBlank { baseSetup.oneLineInstallCommand }
            val scriptBytes = ("set -e\n" + scriptBody + "\n").toByteArray(Charsets.UTF_8)
            channel.setInputStream(ByteArrayInputStream(scriptBytes))
            val outStream = ByteArrayOutputStream()
            val errStream = ByteArrayOutputStream()
            channel.setErrStream(errStream)
            val inp = channel.inputStream
            channel.connect(15000)

            val buf = ByteArray(2048)
            val startWait = System.currentTimeMillis()
            while (true) {
                while (inp.available() > 0) {
                    val r = inp.read(buf, 0, buf.size)
                    if (r <= 0) break
                    outStream.write(buf, 0, r)
                    val chunk = String(buf, 0, r, Charsets.UTF_8).trim()
                    if (chunk.isNotEmpty()) {
                        com.example.vpnclient.core.AppLogger.log("[AWG-SSH] $chunk")
                    }
                }
                if (channel.isClosed) {
                    if (inp.available() > 0) continue
                    break
                }
                if (System.currentTimeMillis() - startWait > 300_000L) {
                    throw RuntimeException("SSH install timed out after 300s")
                }
                try { Thread.sleep(250) } catch (_: Throwable) { break }
            }

            val exitCode = channel.exitStatus
            val errText = String(errStream.toByteArray(), Charsets.UTF_8).trim()
            if (exitCode == 0) {
                com.example.vpnclient.core.AppLogger.log("AWG-SSH: $verTag installed successfully on $cleanHost:${baseSetup.serverPort}")
                baseSetup.copy(
                    sshInstalled = true,
                    statusMessage = if (isFa) {
                        "✓ $verTag با موفقیت روی سرور $cleanHost:${baseSetup.serverPort} نصب شد و کانفیگ آماده اتصال است!"
                    } else {
                        "✓ $verTag successfully installed on $cleanHost:${baseSetup.serverPort} and config is ready!"
                    }
                )
            } else {
                com.example.vpnclient.core.AppLogger.log("AWG-SSH ERROR (code=$exitCode): $errText")
                baseSetup.copy(
                    sshInstalled = false,
                    statusMessage = if (isFa) {
                        "✗ خطا در اجرای نصب روی سرور (کد $exitCode): ${errText.takeLast(120)}"
                    } else {
                        "✗ Remote install failed (exit $exitCode): ${errText.takeLast(120)}"
                    }
                )
            }
        } catch (e: Throwable) {
            val errMsg = e.message ?: e.javaClass.simpleName
            com.example.vpnclient.core.AppLogger.log("AWG-SSH Exception: $errMsg")
            baseSetup.copy(
                sshInstalled = false,
                statusMessage = if (isFa) {
                    "✗ خطای اتصال SSH به $cleanHost: $errMsg"
                } else {
                    "✗ SSH Error ($cleanHost): $errMsg"
                }
            )
        } finally {
            try { channel?.disconnect() } catch (_: Throwable) {}
            try { session?.disconnect() } catch (_: Throwable) {}
        }
    }
}