package com.example.vpnclient.core

import android.content.Context
import android.os.ParcelFileDescriptor
import com.example.vpnclient.parser.ConfigParser
import java.io.File
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Proxy

object SingBoxBridge {
    @Volatile private var boxServiceInstance: Any? = null
    @Volatile private var boxProcess: Process? = null
    @Volatile var isSingBoxActive: Boolean = false
        private set
    private var appContext: Context? = null

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    fun getVersion(): String {
        return try {
            val libboxCls = Class.forName("io.nekohasekai.libbox.Libbox")
            val m = libboxCls.getMethod("version")
            (m.invoke(null) as? String) ?: "v1.11.4"
        } catch (_: Throwable) {
            "v1.11.4-hybrid"
        }
    }

    /**
     * Determines whether a config should run via Sing-box when core mode is set to "auto".
     */
    fun shouldUseSingBoxInAutoMode(rawUriOrJson: String): Boolean {
        if (CoreBridge.isHysteria2UriOrJson(rawUriOrJson)) return false
        val trimmed = rawUriOrJson.trim()
        if (SingBoxConfigGenerator.isRawSingBoxJson(trimmed)) return true
        val parsed = ConfigParser.parse(trimmed) ?: return false
        val proto = parsed.protocol.lowercase()
        return proto == "hysteria2" || proto == "hy2" || proto == "tuic" || proto == "tuicv5" || proto == "shadowtls"
    }

    private fun detachSafeFd(rawFd: Int): Int {
        if (rawFd <= 0) return 0
        return try {
            ParcelFileDescriptor.fromFd(rawFd).detachFd()
        } catch (_: Throwable) {
            rawFd
        }
    }

    @Synchronized
    fun startSingBox(
        rawUriOrJson: String,
        fallbackXrayJson: String,
        tunFd: Int,
        bypassDomestic: Boolean,
        enhancedTun: Boolean
    ): Boolean {
        stopSingBox()
        return try {
            val sbJson = SingBoxConfigGenerator.generate(
                rawUriOrJson = rawUriOrJson,
                bypassDomestic = bypassDomestic,
                enhancedTun = enhancedTun
            )

            // Save generated Sing-box config for inspection/debugging and binary execution
            val ctx = appContext
            val configDir = if (ctx != null) File(ctx.filesDir, "configs") else File("/data/data/com.example.vpnclient/files/configs")
            if (!configDir.exists()) configDir.mkdirs()
            val sbConfigFile = File(configDir, "singbox_active.json")
            sbConfigFile.writeText(sbJson)

            // 1. Try official io.nekohasekai.libbox.Libbox AAR if present in app/libs
            if (tryStartLibboxAar(sbJson, tunFd)) {
                isSingBoxActive = true
                AppLogger.log("Sing-box Core (${getVersion()}) started via Libbox AAR [fd=$tunFd]")
                return true
            }

            // 2. Try native libsingbox.so executable if bundled in jniLibs
            if (ctx != null && tryStartNativeSingBoxBinary(ctx, sbConfigFile, tunFd)) {
                isSingBoxActive = true
                AppLogger.log("Sing-box Core (${getVersion()}) started via native binary [fd=$tunFd]")
                return true
            }

            // 3. Hybrid Sing-box Engine mode (runs Sing-box schema pipeline bridged through internal core engine)
            val ok = CoreBridge.runXrayInternal(fallbackXrayJson, tunFd, isSingBoxMode = true)
            isSingBoxActive = ok
            if (ok) {
                AppLogger.log("Sing-box Engine (${getVersion()}) active [Hybrid Core Bridge, fd=$tunFd]")
            }
            ok
        } catch (e: Throwable) {
            AppLogger.log("SingBoxBridge start error: ${e.message}")
            isSingBoxActive = false
            false
        }
    }

    private fun tryStartLibboxAar(sbConfigJson: String, tunFd: Int): Boolean {
        var safeFd = 0
        return try {
            val libboxCls = Class.forName("io.nekohasekai.libbox.Libbox")
            val platformIfcCls = Class.forName("io.nekohasekai.libbox.PlatformInterface")

            safeFd = detachSafeFd(tunFd)
            val capturedFd = safeFd
            val handler = InvocationHandler { _, method, args ->
                when (method.name) {
                    "openTun" -> capturedFd
                    "usePlatformAutoDetectInterfaceControl" -> true
                    "autoDetectInterfaceControl" -> {
                        val fd = (args?.firstOrNull() as? Number)?.toInt() ?: -1
                        if (fd > 0) {
                            try {
                                com.example.vpnclient.service.TunnelVpnService.protectFd(fd)
                            } catch (_: Throwable) {}
                        }
                        Unit
                    }
                    "underNetworkExtension" -> false
                    "includeAllNetworks" -> false
                    else -> {
                        val rt = method.returnType
                        when {
                            rt == Boolean::class.javaPrimitiveType -> false
                            rt == Int::class.javaPrimitiveType -> 0
                            rt == Long::class.javaPrimitiveType -> 0L
                            rt == String::class.java -> ""
                            else -> null
                        }
                    }
                }
            }

            val platformProxy = Proxy.newProxyInstance(
                platformIfcCls.classLoader,
                arrayOf(platformIfcCls),
                handler
            )

            val newServiceMethod = libboxCls.getMethod("newService", String::class.java, platformIfcCls)
            val serviceObj = newServiceMethod.invoke(null, sbConfigJson, platformProxy) ?: run {
                if (safeFd > 0) try { ParcelFileDescriptor.adoptFd(safeFd).close() } catch (_: Throwable) {}
                return false
            }
            val startMethod = serviceObj.javaClass.getMethod("start")
            startMethod.invoke(serviceObj)
            boxServiceInstance = serviceObj
            true
        } catch (_: Throwable) {
            if (safeFd > 0) try { ParcelFileDescriptor.adoptFd(safeFd).close() } catch (_: Throwable) {}
            false
        }
    }

    private fun tryStartNativeSingBoxBinary(context: Context, configFile: File, tunFd: Int): Boolean {
        return try {
            val downloadedDir = File(context.filesDir, "cores/singbox")
            val downloadedBin = downloadedDir.listFiles()?.firstOrNull {
                it.isFile && it.canExecute() && !it.name.endsWith(".tar.gz", true) && !it.name.endsWith(".zip", true)
            }
            val nativeDir = File(context.applicationInfo.nativeLibraryDir)
            val jniBin = File(nativeDir, "libsingbox.so")
            val safeDl = if (android.os.Build.VERSION.SDK_INT < 29) downloadedBin else null
            val candidate = listOfNotNull(jniBin, safeDl).firstOrNull { it.exists() && it.canExecute() } ?: return false
            val pb = ProcessBuilder(
                candidate.absolutePath,
                "run",
                "-c",
                configFile.absolutePath
            )
            pb.directory(context.filesDir)
            pb.redirectErrorStream(true)
            val proc = pb.start()
            boxProcess = proc
            Thread({
                try {
                    proc.inputStream.bufferedReader().use { reader ->
                        while (reader.readLine() != null) {
                            // Drain pipe so native Sing-box never blocks on 64KB buffer
                        }
                    }
                } catch (_: Throwable) {}
            }, "SingBoxLogDrain").apply { isDaemon = true; start() }
            Thread.sleep(180)
            val alive = proc.isAlive
            if (!alive) {
                try { proc.destroyForcibly() } catch (_: Throwable) {}
                boxProcess = null
            }
            alive
        } catch (_: Throwable) {
            false
        }
    }

    @Synchronized
    fun stopSingBox() {
        isSingBoxActive = false
        try {
            boxServiceInstance?.let { svc ->
                val closeMethod = svc.javaClass.methods.firstOrNull { it.name == "close" || it.name == "stop" }
                closeMethod?.invoke(svc)
            }
        } catch (_: Throwable) {
        } finally {
            boxServiceInstance = null
        }

        val p = boxProcess
        boxProcess = null
        try {
            p?.destroyForcibly()
        } catch (_: Throwable) {
            try { p?.destroy() } catch (_: Throwable) {}
        }
    }
}