package com.example.vpnclient.core

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.security.KeyChain
import android.util.Base64
import com.example.vpnclient.ui.AppTheme
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

object MitmCertManager {
    private const val DIR_MITM = "mitm"
    private const val FILE_CERT = "mycert.crt"
    private const val FILE_KEY = "mycert.key"

    fun getMitmDir(context: Context): File =
        File(context.applicationContext.filesDir, DIR_MITM).apply { mkdirs() }

    fun getCertFile(context: Context): File = File(getMitmDir(context), FILE_CERT)

    fun getKeyFile(context: Context): File = File(getMitmDir(context), FILE_KEY)

    fun hasValidCertPair(context: Context): Boolean {
        val cf = getCertFile(context)
        val kf = getKeyFile(context)
        return cf.exists() && cf.length() > 100 && kf.exists() && kf.length() > 100
    }

    fun ensureCertsExist(context: Context): Boolean {
        if (hasValidCertPair(context)) return true
        return generatePersonalCa(context)
    }

    fun generatePersonalCa(context: Context): Boolean {
        return try {
            val kpg = KeyPairGenerator.getInstance("RSA")
            kpg.initialize(2048, SecureRandom())
            val kp = kpg.generateKeyPair()

            val rndBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
            rndBytes[0] = ((rndBytes[0].toInt() and 0x7F) or 0x01).toByte()
            val serial = BigInteger(1, rndBytes)

            val now = System.currentTimeMillis()
            val notBefore = Date(now - 86400_000L)
            val notAfter = Date(now + 3650L * 86400_000L)

            val shortTag = Base64.encodeToString(rndBytes.copyOf(4), Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
            val issuerName = derSequence(
                derSet(derSequence(derOid(2, 5, 4, 10), derUtf8String("KeepConnect"))),
                derSet(derSequence(derOid(2, 5, 4, 3), derUtf8String("KeepConnect MITM CA $shortTag")))
            )

            val sigAlg = derSequence(derOid(1, 2, 840, 113549, 1, 1, 11), derNull())
            val validity = derSequence(derUtcTime(notBefore), derUtcTime(notAfter))
            val spki = kp.public.encoded

            val pubDigest = MessageDigest.getInstance("SHA-1").digest(spki)
            val extBasicConstraints = derSequence(
                derOid(2, 5, 29, 19),
                derBoolean(true),
                derOctetString(derSequence(derBoolean(true)))
            )
            // keyUsage: digitalSignature(0), keyCertSign(5), cRLSign(6) -> bit mask 0x86 (unused=1)
            val extKeyUsage = derSequence(
                derOid(2, 5, 29, 15),
                derBoolean(true),
                derOctetString(derBitString(1, byteArrayOf(0x86.toByte())))
            )
            val extSki = derSequence(
                derOid(2, 5, 29, 14),
                derOctetString(derOctetString(pubDigest))
            )
            val extensions = derExplicitTag(3, derSequence(extBasicConstraints, extKeyUsage, extSki))

            val tbsCert = derSequence(
                derExplicitTag(0, derInteger(BigInteger.valueOf(2))),
                derInteger(serial),
                sigAlg,
                issuerName,
                validity,
                issuerName,
                spki,
                extensions
            )

            val signer = Signature.getInstance("SHA256withRSA")
            signer.initSign(kp.private)
            signer.update(tbsCert)
            val sigBytes = signer.sign()

            val fullCertDer = derSequence(tbsCert, sigAlg, derBitString(0, sigBytes))

            // Validate X.509 certificate structure with Android's CertificateFactory before saving
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(fullCertDer))

            val certPem = wrapPem("CERTIFICATE", fullCertDer)
            val keyPem = wrapPem("PRIVATE KEY", kp.private.encoded)

            getCertFile(context).writeText(certPem, Charsets.UTF_8)
            getKeyFile(context).writeText(keyPem, Charsets.UTF_8)
            AppLogger.log("MITM-CA: Generated personal RSA-2048 Root CA (mycert.crt & mycert.key)")
            true
        } catch (e: Throwable) {
            AppLogger.log("MITM-CA ERROR: ${e.message}")
            false
        }
    }

    fun importCertOrKey(context: Context, uri: Uri, isPrivateKey: Boolean): Boolean {
        return try {
            val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return false
            if (bytes.size < 64 || bytes.size > 256 * 1024) return false
            val target = if (isPrivateKey) getKeyFile(context) else getCertFile(context)
            target.writeBytes(bytes)
            AppLogger.log("MITM-CA: Imported custom ${target.name} (${bytes.size} bytes)")
            true
        } catch (_: Throwable) {
            false
        }
    }

    fun launchAndroidCaInstall(context: Context): String {
        val isFa = AppTheme.isFa
        if (!ensureCertsExist(context)) {
            return if (isFa) "✗ خطا در ساخت سرتیفیکیت CA" else "✗ Failed to generate CA certificate"
        }
        return try {
            val pem = getCertFile(context).readText(Charsets.UTF_8)
            val b64 = pem.replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replace("\r", "").replace("\n", "").trim()
            val derBytes = Base64.decode(b64, Base64.DEFAULT)

            val intent = KeyChain.createInstallIntent().apply {
                putExtra(KeyChain.EXTRA_CERTIFICATE, derBytes)
                putExtra(KeyChain.EXTRA_NAME, "KeepConnect MITM CA")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
            if (isFa) "✓ صفحه نصب سرتیفیکیت باز شد؛ نام دلخواه بدهید و تایید کنید" else "✓ CA installer opened; confirm installation in Android Security"
        } catch (_: Throwable) {
            try {
                val secIntent = Intent(Settings.ACTION_SECURITY_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(secIntent)
            } catch (_: Throwable) {}
            if (isFa) "⚠ سرتیفیکیت در ${getCertFile(context).absolutePath} آماده است؛ از Security نصب کنید" else "⚠ Cert saved at ${getCertFile(context).absolutePath}; install via Security settings"
        }
    }

    private fun wrapPem(type: String, der: ByteArray): String {
        val b64 = Base64.encodeToString(der, Base64.NO_WRAP)
        val sb = StringBuilder()
        sb.append("-----BEGIN ").append(type).append("-----\n")
        var i = 0
        while (i < b64.length) {
            sb.append(b64, i, (i + 64).coerceAtMost(b64.length)).append('\n')
            i += 64
        }
        sb.append("-----END ").append(type).append("-----\n")
        return sb.toString()
    }

    private fun derTag(tag: Int, body: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(body.size + 6)
        out.write(tag)
        val len = body.size
        when {
            len < 128 -> out.write(len)
            len < 256 -> { out.write(0x81); out.write(len) }
            len < 65536 -> { out.write(0x82); out.write(len ushr 8); out.write(len and 0xFF) }
            else -> { out.write(0x83); out.write(len ushr 16); out.write((len ushr 8) and 0xFF); out.write(len and 0xFF) }
        }
        out.write(body)
        return out.toByteArray()
    }

    private fun derSequence(vararg items: ByteArray): ByteArray {
        val bos = ByteArrayOutputStream()
        for (item in items) bos.write(item)
        return derTag(0x30, bos.toByteArray())
    }

    private fun derSet(vararg items: ByteArray): ByteArray {
        val bos = ByteArrayOutputStream()
        for (item in items) bos.write(item)
        return derTag(0x31, bos.toByteArray())
    }

    private fun derExplicitTag(tagNo: Int, inner: ByteArray): ByteArray = derTag(0xA0 or tagNo, inner)
    private fun derInteger(v: BigInteger): ByteArray = derTag(0x02, v.toByteArray())
    private fun derBoolean(b: Boolean): ByteArray = derTag(0x01, byteArrayOf(if (b) 0xFF.toByte() else 0x00))
    private fun derNull(): ByteArray = byteArrayOf(0x05, 0x00)
    private fun derOctetString(b: ByteArray): ByteArray = derTag(0x04, b)
    private fun derUtf8String(s: String): ByteArray = derTag(0x0C, s.toByteArray(Charsets.UTF_8))

    private fun derBitString(unusedBits: Int, data: ByteArray): ByteArray {
        val body = ByteArray(data.size + 1)
        body[0] = unusedBits.toByte()
        System.arraycopy(data, 0, body, 1, data.size)
        return derTag(0x03, body)
    }

    private fun derUtcTime(date: Date): ByteArray {
        val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        return derTag(0x17, fmt.format(date).toByteArray(Charsets.US_ASCII))
    }

    private fun derOid(vararg arcs: Int): ByteArray {
        val bos = ByteArrayOutputStream()
        bos.write(arcs[0] * 40 + arcs[1])
        for (i in 2 until arcs.size) {
            var v = arcs[i]
            val stack = IntArray(6)
            var sp = 0
            stack[sp++] = v and 0x7F
            v = v ushr 7
            while (v > 0) {
                stack[sp++] = (v and 0x7F) or 0x80
                v = v ushr 7
            }
            for (k in sp - 1 downTo 0) bos.write(stack[k])
        }
        return derTag(0x06, bos.toByteArray())
    }
}