package com.example.vpnclient.core

import android.content.Context
import android.net.VpnService
import com.example.vpnclient.parser.ParsedConfig
import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import com.jcraft.jsch.SocketFactory
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Properties
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Real SSH Dynamic SOCKS5 Tunnel bridge powered by bundled JSch (com.github.mwiede:jsch).
 * Supports `ssh://user:pass@host:port#Remark` and optional PEM private key authentication.
 * Uses Android VpnService.protect() on the underlying SSH TCP socket to prevent routing loops.
 */
object SshTunnelBridge {
    const val LOCAL_SSH_SOCKS_PORT = 10828

    @Volatile private var activeVpnService: VpnService? = null
    @Volatile private var sshSession: Session? = null
    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var workerPool = Executors.newCachedThreadPool()
    private val running = AtomicBoolean(false)

    @Volatile var isRunning: Boolean = false
        private set
    @Volatile var activeLocalPort: Int = 0
        private set
    @Volatile var lastError: String = ""
        private set

    fun protectActiveSocket(vpnService: VpnService?) {
        activeVpnService = vpnService
    }

    fun measurePing(parsed: ParsedConfig, timeoutMs: Int = 2200): Long {
        val host = parsed.server.trim().removeSurrounding("[", "]")
        val port = parsed.port.takeIf { it in 1..65535 } ?: 22
        if (host.isBlank()) return -1L
        var s: Socket? = null
        return try {
            val t0 = System.nanoTime()
            s = Socket()
            s.tcpNoDelay = true
            activeVpnService?.let { svc -> try { svc.protect(s) } catch (_: Throwable) {} }
            s.connect(InetSocketAddress(InetAddress.getByName(host), port), timeoutMs)
            s.soTimeout = timeoutMs
            val buf = ByteArray(64)
            val r = s.getInputStream().read(buf)
            val banner = if (r > 0) String(buf, 0, r, Charsets.US_ASCII) else ""
            if (banner.startsWith("SSH-")) {
                ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            } else -1L
        } catch (_: Throwable) {
            -1L
        } finally {
            try { s?.close() } catch (_: Throwable) {}
        }
    }

    @Synchronized
    fun start(context: Context?, parsed: ParsedConfig): Int {
        stop()
        lastError = ""
        val host = parsed.server.trim().removeSurrounding("[", "]")
        val port = parsed.port.takeIf { it in 1..65535 } ?: 22
        val user = parsed.uuid.trim().ifBlank { "root" }
        val pass = parsed.encryption.takeUnless { it == "none" }?.trim().orEmpty()
        val privKeyPem = parsed.publicKey.trim()

        if (host.isBlank()) {
            lastError = "SSH host is empty"
            return 0
        }

        return try {
            val jsch = JSch()
            if (privKeyPem.contains("PRIVATE KEY")) {
                jsch.addIdentity(
                    "kpc-key",
                    privKeyPem.toByteArray(Charsets.UTF_8),
                    null,
                    pass.takeIf { it.isNotEmpty() }?.toByteArray(Charsets.UTF_8)
                )
            }
            val session = jsch.getSession(user, host, port)
            if (pass.isNotEmpty() && !privKeyPem.contains("PRIVATE KEY")) {
                session.setPassword(pass)
            }
            val cfg = Properties().apply {
                put("StrictHostKeyChecking", "no")
                put("PreferredAuthentications", "publickey,password,keyboard-interactive")
                put("Compression", "yes")
            }
            session.setConfig(cfg)
            session.serverAliveInterval = 20_000
            session.serverAliveCountMax = 3
            session.setSocketFactory(object : SocketFactory {
                override fun createSocket(h: String, p: Int): Socket {
                    val sock = Socket()
                    sock.tcpNoDelay = true
                    activeVpnService?.let { svc -> try { svc.protect(sock) } catch (_: Throwable) {} }
                    sock.connect(InetSocketAddress(InetAddress.getByName(h), p), 10_000)
                    return sock
                }
                override fun getInputStream(socket: Socket): InputStream = socket.getInputStream()
                override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()
            })
            AppLogger.log("SSH TUNNEL: Connecting $user@$host:$port...")
            session.connect(12_000)
            sshSession = session

            val srv = ServerSocket()
            srv.reuseAddress = true
            srv.bind(InetSocketAddress("127.0.0.1", LOCAL_SSH_SOCKS_PORT))
            serverSocket = srv
            if (workerPool.isShutdown) workerPool = Executors.newCachedThreadPool()
            running.set(true)
            isRunning = true
            activeLocalPort = LOCAL_SSH_SOCKS_PORT
            AppLogger.log("SSH TUNNEL: Dynamic SOCKS5 ready on 127.0.0.1:$LOCAL_SSH_SOCKS_PORT")

            workerPool.execute {
                while (running.get() && !srv.isClosed) {
                    try {
                        val client = srv.accept()
                        workerPool.execute { handleSocksClient(client, session) }
                    } catch (_: Throwable) {
                        if (!running.get()) break
                    }
                }
            }
            LOCAL_SSH_SOCKS_PORT
        } catch (e: Throwable) {
            lastError = "SSH connect failed: ${e.message}"
            AppLogger.log("ERROR: $lastError")
            stop()
            0
        }
    }

    private fun readExact(inp: InputStream, n: Int): ByteArray? {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = inp.read(buf, off, n - off)
            if (r <= 0) return null
            off += r
        }
        return buf
    }

    private fun handleSocksClient(client: Socket, session: Session) {
        var ch: ChannelDirectTCPIP? = null
        try {
            if (!session.isConnected) return
            client.tcpNoDelay = true
            client.soTimeout = 20_000
            val cIn = client.getInputStream()
            val cOut = client.getOutputStream()

            if (cIn.read() != 0x05) return
            val nMethods = cIn.read()
            if (nMethods <= 0) return
            readExact(cIn, nMethods) ?: return
            cOut.write(byteArrayOf(0x05, 0x00))
            cOut.flush()

            val hdr = readExact(cIn, 4) ?: return
            if (hdr[0] != 0x05.toByte() || hdr[1] != 0x01.toByte()) {
                cOut.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                cOut.flush()
                return
            }
            val destHost = when (hdr[3].toInt() and 0xFF) {
                0x01 -> {
                    val b = readExact(cIn, 4) ?: return
                    InetAddress.getByAddress(b).hostAddress ?: return
                }
                0x03 -> {
                    val dLen = cIn.read()
                    if (dLen <= 0) return
                    String(readExact(cIn, dLen) ?: return, Charsets.UTF_8)
                }
                0x04 -> {
                    val b = readExact(cIn, 16) ?: return
                    InetAddress.getByAddress(b).hostAddress ?: return
                }
                else -> return
            }
            val pBytes = readExact(cIn, 2) ?: return
            val destPort = ((pBytes[0].toInt() and 0xFF) shl 8) or (pBytes[1].toInt() and 0xFF)

            ch = session.openChannel("direct-tcpip") as ChannelDirectTCPIP
            ch.setHost(destHost)
            ch.setPort(destPort)
            val chIn = ch.inputStream
            val chOut = ch.outputStream
            ch.connect(8_000)

            cOut.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            cOut.flush()
            client.soTimeout = 0

            val tUp = workerPool.submit {
                try {
                    val buf = ByteArray(16384)
                    while (true) {
                        val r = cIn.read(buf)
                        if (r <= 0) break
                        chOut.write(buf, 0, r)
                        chOut.flush()
                    }
                } catch (_: Throwable) {} finally {
                    try { chOut.close() } catch (_: Throwable) {}
                }
            }
            try {
                val buf = ByteArray(16384)
                while (true) {
                    val r = chIn.read(buf)
                    if (r <= 0) break
                    cOut.write(buf, 0, r)
                    cOut.flush()
                }
            } catch (_: Throwable) {}
            try { tUp.cancel(true) } catch (_: Throwable) {}
        } catch (_: Throwable) {
        } finally {
            try { ch?.disconnect() } catch (_: Throwable) {}
            try { client.close() } catch (_: Throwable) {}
        }
    }

    @Synchronized
    fun stop() {
        running.set(false)
        isRunning = false
        activeLocalPort = 0
        try { serverSocket?.close() } catch (_: Throwable) {}
        serverSocket = null
        try { sshSession?.disconnect() } catch (_: Throwable) {}
        sshSession = null
    }
}
