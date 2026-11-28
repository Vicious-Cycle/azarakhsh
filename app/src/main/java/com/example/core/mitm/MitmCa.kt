package com.example.core.mitm

import android.content.ContentValues
import android.content.Context
import android.content.ComponentName
import android.content.Intent
import android.provider.Settings
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.security.KeyChain
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Manages the local MITM Root CA (persisted in app files) and issues per-host leaf certificates
 * via [CertBuilder] for TLS termination when relaying HTTPS through Google Apps Script.
 */
class MitmCa(context: Context) {

    private val appContext = context.applicationContext

    private val caDir = File(context.applicationContext.filesDir, "mitm_ca")
    private val certFile = File(caDir, "ca_cert.der")
    private val privFile = File(caDir, "ca_priv.pk8")
    private val pubFile = File(caDir, "ca_pub.x509")

    private val random = SecureRandom()
    private val hostContexts = ConcurrentHashMap<String, SSLContext>()

    private val caCert: X509Certificate
    private val caPrivateKey: PrivateKey
    private val caPublicKey: PublicKey

    private val leafKeyPair: KeyPair by lazy {
        KeyPairGenerator.getInstance("RSA").apply {
            initialize(2048, random)
        }.generateKeyPair()
    }

    init {
        val loaded = loadCa()
        if (loaded != null) {
            caCert = loaded.first
            caPrivateKey = loaded.second
            caPublicKey = loaded.third
        } else {
            val created = createAndSaveCa()
            caCert = created.first
            caPrivateKey = created.second
            caPublicKey = created.third
        }
    }

    fun sslContextForHost(host: String): SSLContext {
        val clean = host.trim().lowercase().ifBlank { "localhost" }
        return hostContexts.getOrPut(clean) { buildLeafContext(clean) }
    }

    /**
     * Builds an X509TrustManager that trusts both the Android system CA store and leaf certificates
     * cryptographically signed by this device's local MitmCa (for the In-App Browser's OkHttp SOCKS5 client).
     */
    fun buildCompositeTrustManager(): X509TrustManager {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        val systemTm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val localCaPub = caPublicKey
        val localCaCert = caCert

        return object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {
                systemTm.checkClientTrusted(chain, authType)
            }

            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
                try {
                    systemTm.checkServerTrusted(chain, authType)
                    return
                } catch (sysErr: java.security.cert.CertificateException) {
                    if (chain.isNullOrEmpty()) throw sysErr
                    try {
                        val leaf = chain[0]
                        leaf.checkValidity()
                        leaf.verify(localCaPub)
                        return
                    } catch (_: Exception) {
                        throw sysErr
                    }
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> =
                systemTm.acceptedIssuers + arrayOf(localCaCert)
        }
    }

    fun caCertificateDer(): ByteArray = caCert.encoded

    /**
     * Cryptographically verifies that an Android WebView SslError was caused specifically by
     * a leaf certificate signed by this device's local MitmCa (and valid for the requested host).
     * Never blindly returns true for arbitrary network MITM certificates.
     */
    fun verifyMitmSslError(error: android.net.http.SslError?): Boolean = runCatching {
        val sslCert = error?.certificate ?: return@runCatching false
        val leafCert: X509Certificate = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            sslCert.x509Certificate
        } else {
            val bundle = android.net.http.SslCertificate.saveState(sslCert)
            val bytes = bundle.getByteArray("x509-certificate") ?: return@runCatching false
            CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
        } ?: return@runCatching false

        leafCert.checkValidity()
        leafCert.verify(caPublicKey)

        val reqHost = android.net.Uri.parse(error.url ?: "").host?.trim()?.lowercase()
        if (!reqHost.isNullOrEmpty()) {
            val sanMatch = leafCert.subjectAlternativeNames?.any { entry ->
                entry.size >= 2 && entry[1].toString().equals(reqHost, ignoreCase = true)
            } == true
            val cnMatch = leafCert.subjectX500Principal?.name?.lowercase()
                ?.contains("cn=$reqHost") == true
            if (!sanMatch && !cnMatch) return@runCatching false
        }
        true
    }.getOrDefault(false)

    fun isCaInstalled(): Boolean {
        val targetDer = caCert.encoded
        val inAndroidStore = runCatching {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null)
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                val cert = ks.getCertificate(alias) ?: continue
                if (cert.encoded.contentEquals(targetDer)) return@runCatching true
            }
            false
        }.getOrDefault(false)
        if (inAndroidStore) return true

        return runCatching {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as KeyStore?)
            val x509 = tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            x509?.acceptedIssuers?.any { it.encoded.contentEquals(targetDer) } == true
        }.getOrDefault(false)
    }

    @Suppress("DEPRECATION")
    fun createInstallIntent(): Intent {
        return KeyChain.createInstallIntent().apply {
            putExtra(KeyChain.EXTRA_CERTIFICATE, caCert.encoded)
            putExtra(KeyChain.EXTRA_NAME, CA_COMMON_NAME)
        }
    }

    /**
     * Ordered list of Settings intents for Android 11+ (including Samsung One UI in Persian/other locales)
     * so the user is taken as directly as possible to the CA certificate installation screen.
     */
    fun createDirectCaInstallIntents(): List<Intent> = listOf(
        // Direct Settings CA install warning -> file picker (never com.android.certinstaller)
        Intent().setComponent(
            ComponentName("com.android.settings", "com.android.settings.security.InstallCaCertificateWarning")
        ),
        // Samsung One UI: Other security settings ("سایر تنظیمات امنیتی") -> Install from device storage
        Intent().setComponent(
            ComponentName("com.android.settings", "com.android.settings.Settings\$OtherSecuritySettingsActivity")
        ),
        // Xiaomi MIUI / HyperOS / AOSP: Encryption & credentials
        Intent().setComponent(
            ComponentName("com.android.settings", "com.android.settings.Settings\$EncryptionAndCredentialActivity")
        ),
        Intent().setComponent(
            ComponentName("com.android.settings", "com.android.settings.Settings\$UserCredentialsSettingsActivity")
        ),
        Intent("android.settings.USER_CREDENTIALS_SETTINGS"),
        Intent(Settings.ACTION_SECURITY_SETTINGS),
        Intent(Settings.ACTION_SETTINGS)
    )

    /**
     * Android 11+ no longer installs CA certificates from KeyChain.createInstallIntent().
     * Saves the CA as Downloads/ScriptTunnel-CA.crt with IS_PENDING handling so Samsung My Files
     * and the Android certificate picker immediately see it.
     */
    fun exportCaToDownloads(): Boolean = runCatching {
        val name = "ScriptTunnel-CA.crt"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = appContext.contentResolver
            runCatching {
                resolver.delete(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    "${MediaStore.MediaColumns.DISPLAY_NAME}=?",
                    arrayOf(name)
                )
            }
            val values = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, name)
                put(MediaStore.MediaColumns.MIME_TYPE, "application/x-x509-ca-cert")
                put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return@runCatching false
            resolver.openOutputStream(uri)?.use { it.write(caCert.encoded) } ?: return@runCatching false
            val done = ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }
            resolver.update(uri, done, null, null)
            true
        } else {
            @Suppress("DEPRECATION")
            val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            dir.mkdirs()
            File(dir, name).writeBytes(caCert.encoded)
            true
        }
    }.getOrDefault(false)

    private fun buildLeafContext(host: String): SSLContext {
        val now = System.currentTimeMillis()
        val notBefore = Date(now - 86_400_000L)
        val notAfter = Date(now + 365L * 86_400_000L)
        val serial = BigInteger(63, random).add(BigInteger.ONE)

        val leafDer = CertBuilder.build(
            leafKeyPair.public,
            host,
            caPrivateKey,
            caPublicKey,
            CA_COMMON_NAME,
            serial,
            notBefore,
            notAfter,
            false,
            listOf(host)
        )
        val cf = CertificateFactory.getInstance("X.509")
        val leafCert = cf.generateCertificate(ByteArrayInputStream(leafDer)) as X509Certificate

        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setKeyEntry("leaf", leafKeyPair.private, charArrayOf(), arrayOf(leafCert, caCert))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(ks, charArrayOf())
        }
        return SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, null, random)
        }
    }

    private fun loadCa(): Triple<X509Certificate, PrivateKey, PublicKey>? {
        if (!certFile.exists() || !privFile.exists() || !pubFile.exists()) return null
        return runCatching {
            val cf = CertificateFactory.getInstance("X.509")
            val cert = cf.generateCertificate(ByteArrayInputStream(certFile.readBytes())) as X509Certificate
            val kf = KeyFactory.getInstance("RSA")
            val priv = kf.generatePrivate(PKCS8EncodedKeySpec(privFile.readBytes()))
            val pub = kf.generatePublic(X509EncodedKeySpec(pubFile.readBytes()))
            Triple(cert, priv, pub)
        }.getOrNull()
    }

    private fun createAndSaveCa(): Triple<X509Certificate, PrivateKey, PublicKey> {
        caDir.mkdirs()
        val kp = KeyPairGenerator.getInstance("RSA").apply {
            initialize(2048, random)
        }.generateKeyPair()

        val now = System.currentTimeMillis()
        val notBefore = Date(now - 86_400_000L)
        val notAfter = Date(now + 10L * 365L * 86_400_000L)
        val serial = BigInteger(63, random).add(BigInteger.ONE)

        val der = CertBuilder.build(
            kp.public,
            CA_COMMON_NAME,
            kp.private,
            kp.public,
            CA_COMMON_NAME,
            serial,
            notBefore,
            notAfter,
            true,
            null
        )

        certFile.writeBytes(der)
        privFile.writeBytes(kp.private.encoded)
        pubFile.writeBytes(kp.public.encoded)

        val cf = CertificateFactory.getInstance("X.509")
        val cert = cf.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        return Triple(cert, kp.private, kp.public)
    }

    companion object {
        const val CA_COMMON_NAME = "ScriptTunnel Local CA"
        @Volatile var isInAppBrowserActive: Boolean = false
        private const val CA_GUIDE_CHANNEL_ID = "azarakhsh_ca_guide"
        private const val CA_GUIDE_NOTIF_ID = 4602

        fun showCaGuideNotification(context: Context) {
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    androidx.core.content.ContextCompat.checkSelfPermission(
                        context,
                        android.Manifest.permission.POST_NOTIFICATIONS
                    ) != android.content.pm.PackageManager.PERMISSION_GRANTED
                ) {
                    return
                }
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? android.app.NotificationManager ?: return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    val ch = android.app.NotificationChannel(
                        CA_GUIDE_CHANNEL_ID,
                        "راهنمای نصب گواهی امنیتی",
                        android.app.NotificationManager.IMPORTANCE_HIGH
                    )
                    nm.createNotificationChannel(ch)
                }
                val brand = "${Build.MANUFACTURER} ${Build.BRAND}".lowercase()
                val isFa = java.util.Locale.getDefault().language.equals("fa", ignoreCase = true)
                val (title, body) = when {
                    brand.contains("samsung") && isFa ->
                        "راهنمای نصب گواهی (سامسونگ)" to
                            "۱) سایر تنظیمات امنیتی ← ۲) نصب از حافظه دستگاه ← ۳) گواهی CA ← ۴) انتخاب \u2066ScriptTunnel-CA.crt\u2069 از \u2066Downloads\u2069"
                    brand.contains("samsung") && !isFa ->
                        "راهنمای نصب گواهی (سامسونگ)" to
                            "۱) \u2066Other security settings\u2069 ← ۲) \u2066Install from device storage\u2069 ← ۳) \u2066CA certificate\u2069 ← ۴) انتخاب \u2066ScriptTunnel-CA.crt\u2069"
                    (brand.contains("xiaomi") || brand.contains("redmi") || brand.contains("poco")) && isFa ->
                        "راهنمای نصب گواهی (شیائومی)" to
                            "۱) رمزگذاری و اعتبارنامه‌ها ← ۲) نصب گواهینامه ← ۳) گواهی CA ← ۴) نصب در هر حال و انتخاب \u2066ScriptTunnel-CA.crt\u2069"
                    (brand.contains("xiaomi") || brand.contains("redmi") || brand.contains("poco")) && !isFa ->
                        "راهنمای نصب گواهی (شیائومی)" to
                            "۱) \u2066Encryption & credentials\u2069 ← ۲) \u2066Install a certificate\u2069 ← ۳) \u2066CA certificate\u2069 ← ۴) انتخاب \u2066ScriptTunnel-CA.crt\u2069"
                    isFa ->
                        "راهنمای نصب گواهی امنیتی" to
                            "۱) رمزگذاری و اعتبارنامه‌ها ← ۲) نصب گواهینامه ← ۳) گواهی CA ← ۴) انتخاب \u2066ScriptTunnel-CA.crt\u2069 از \u2066Downloads\u2069"
                    else ->
                        "راهنمای نصب گواهی امنیتی" to
                            "۱) \u2066Encryption & credentials\u2069 ← ۲) \u2066Install a certificate\u2069 ← ۳) \u2066CA certificate\u2069 ← ۴) انتخاب \u2066ScriptTunnel-CA.crt\u2069"
                }
                val notif = androidx.core.app.NotificationCompat.Builder(context, CA_GUIDE_CHANNEL_ID)
                    .setSmallIcon(android.R.drawable.ic_lock_lock)
                    .setContentTitle(title)
                    .setContentText(body)
                    .setStyle(androidx.core.app.NotificationCompat.BigTextStyle().bigText(body))
                    .setPriority(androidx.core.app.NotificationCompat.PRIORITY_HIGH)
                    .setAutoCancel(true)
                    .build()
                nm.notify(CA_GUIDE_NOTIF_ID, notif)
            }
        }

        fun cancelCaGuideNotification(context: Context) {
            runCatching {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? android.app.NotificationManager ?: return
                nm.cancel(CA_GUIDE_NOTIF_ID)
            }
        }
    }
}
