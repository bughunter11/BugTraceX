package com.bugtracex.app.license

import android.content.Context
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.CertificatePinner
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

sealed class LicenseState {
    object None : LicenseState()                 // abhi tak koi token nahi
    data class Valid(val secondsLeft: Long) : LicenseState()
    object Expired : LicenseState()              // token ki exp nikal gayi, online aakar renew karo
    object Pending : LicenseState()              // admin approval ka wait
    object Rejected : LicenseState()             // admin ne reject kiya
    data class Blocked(val reason: String) : LicenseState()
    object NetworkError : LicenseState()
}

object LicenseManager {

    private const val BASE_URL = "https://bugtracex-60092746153.development.catalystserverless.in/server/api"
    private const val PUBLIC_KEY_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAET5Q2bFN6jIbqZGFXI3pYYkJuG+nSdDzWUTGpHf8Sz4u9gntUz2cGNI5p47fPnyj6+MIb1uHDpQnnbdSuYYjOmw=="

    private const val PREFS = "btx_lic_secure"
    private const val KEYSTORE_ALIAS = "btx_lic_hmac_key"
    private const val CLOCK_TOLERANCE_SEC = 300L
    private val DEVICE_RE = Regex("^[0-9a-f]{16}$")

    // Sirf license ke liye alag client: system ka proper trust store (trust-all NAHI) + pinning.
    // HostCheckEngine / ScanEngine ke trust-all clients ko yahan kabhi use mat karna.
    private val http: OkHttpClient by lazy {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        val tm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val sc = SSLContext.getInstance("TLS")
        sc.init(null, arrayOf<TrustManager>(tm), null)
        val b = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .sslSocketFactory(sc.socketFactory, tm)
        b.certificatePinner(
            CertificatePinner.Builder().add("bugtracex-60092746153.development.catalystserverless.in", "sha256/nWN7PSep5XDQdge5zK24CnCRXHr3KvzhKEGxsdqCX9E=").build()
        )
        b.build()
    }

    private val publicKey by lazy {
        KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(Base64.decode(PUBLIC_KEY_B64, Base64.DEFAULT)))
    }

    // ---------------- Encrypted storage (Keystore-backed) ----------------
    // Pehle plain SharedPreferences thi (root se seedhi padhi/badli ja sakti thi).
    // Ab AES-256-GCM + Android Keystore se encrypted file: naam aur value dono encrypted,
    // key hardware/StrongBox me rehti hai, file se nikaal ke copy karne se bhi kaam nahi chalega.
    private fun prefs(ctx: Context) = run {
        val masterKey = MasterKey.Builder(ctx.applicationContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            ctx.applicationContext,
            PREFS,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    // Device-bound HMAC key, Android Keystore me (export nahi ho sakti, root se bhi nahi).
    // Isse "floor" (clock-rollback watermark) ko sign karte hain taaki koi usse haath se badal
    // ke purana check wapas na laa sake.
    private fun hmacKey(): javax.crypto.SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!ks.containsAlias(KEYSTORE_ALIAS)) {
            val kg = javax.crypto.KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore")
            kg.init(KeyGenParameterSpec.Builder(KEYSTORE_ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY).build())
            kg.generateKey()
        }
        val entry = ks.getEntry(KEYSTORE_ALIAS, null) as KeyStore.SecretKeyEntry
        return entry.secretKey
    }

    private fun sign(data: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(hmacKey())
        return Base64.encodeToString(mac.doFinal(data.toByteArray()), Base64.NO_WRAP)
    }

    // ---------------- Device ID (16 hex) ----------------
    fun deviceId(ctx: Context): String {
        val raw = (Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ANDROID_ID) ?: "").lowercase()
        if (DEVICE_RE.matches(raw)) return raw
        val d = MessageDigest.getInstance("SHA-256").digest((raw + ctx.packageName).toByteArray())
        return d.joinToString("") { "%02x".format(it) }.take(16)
    }

    // ---------------- Offline check (scan start pe sirf ye) ----------------
    fun check(ctx: Context): LicenseState {
        val p = prefs(ctx)
        val token = p.getString("token", null) ?: return LicenseState.None

        val pl = verifyToken(token) ?: return wipeAndBlock(ctx, "bad_token")
        if (pl.optString("did") != deviceId(ctx)) return wipeAndBlock(ctx, "device_mismatch")

        val now = System.currentTimeMillis() / 1000
        val lastSeen = readFloor(p)
        // Clock peeche kiya to block (token wipe nahi, clock theek karne par wapas chalega)
        if (now + CLOCK_TOLERANCE_SEC < lastSeen) return LicenseState.Blocked("clock")
        if (now > lastSeen) writeFloor(p, now)

        val exp = pl.optLong("exp", 0L)
        if (now >= exp) return LicenseState.Expired
        // Offline timer: last server check ke baad ka asli time (date badalne se fayda nahi)
        val left = offlineLeft(ctx, p) ?: return LicenseState.Expired
        return LicenseState.Valid(minOf(exp - now, left))
    }

    fun isAllowed(ctx: Context): Boolean = check(ctx) is LicenseState.Valid

    // Token ka aadha time beet gaya ho to chupke renew
    fun shouldRefresh(ctx: Context): Boolean {
        val token = prefs(ctx).getString("token", null) ?: return false
        val pl = verifyToken(token) ?: return false
        val now = System.currentTimeMillis() / 1000
        val iat = pl.optLong("iat", 0L)
        val exp = pl.optLong("exp", 0L)
        return now >= iat + (exp - iat) / 2
    }

    suspend fun ensure(ctx: Context, force: Boolean = false): LicenseState {
        val st = check(ctx)
        if (st is LicenseState.Blocked) return st
        if (!force && st is LicenseState.Valid && !shouldRefresh(ctx)) return st
        val r = sync(ctx)
        if (r is LicenseState.NetworkError) {
            // Network nahi: Valid ya Expired wahi rehne do, warna NetworkError dikhao
            return if (st is LicenseState.Valid || st is LicenseState.Expired) st else r
        }
        return r
    }

    // ---------------- Server sync (/license/check, zarurat par /license/request) ----------------
    suspend fun sync(ctx: Context): LicenseState = withContext(Dispatchers.IO) {
        val dev = deviceId(ctx)
        val nonce = randomNonce()

        val res = post("/license/check", JSONObject().put("deviceId", dev).put("nonce", nonce))
            ?: return@withContext LicenseState.NetworkError

        var status = res.optString("status")
        if (status == "unknown") {
            val r2 = post(
                "/license/request",
                JSONObject().put("deviceId", dev).put("model", Build.MODEL ?: "?")
            ) ?: return@withContext LicenseState.NetworkError
            status = r2.optString("status")
        }

        when (status) {
            "approved" -> {
                val token = res.optString("token", "")
                val pl = verifyToken(token) ?: return@withContext wipeAndBlock(ctx, "bad_token")
                if (pl.optString("nonce") != nonce) return@withContext wipeAndBlock(ctx, "nonce_mismatch")
                if (pl.optString("did") != dev) return@withContext wipeAndBlock(ctx, "device_mismatch")
                val iat = pl.optLong("iat", 0L)
                val now = System.currentTimeMillis() / 1000
                if (kotlin.math.abs(now - iat) > 600) return@withContext LicenseState.Blocked("clock")
                val p = prefs(ctx)
                p.edit()
                    .putString("token", token)
                    .apply()
                writeFloor(p, maxOf(readFloor(p), iat, now))
                writeAnchor(ctx, p, pl.optLong("exp", 0L) - iat)
                check(ctx)
            }
            "pending" -> { prefs(ctx).edit().remove("token").apply(); LicenseState.Pending }
            "rejected" -> { prefs(ctx).edit().remove("token").apply(); LicenseState.Rejected }
            "", "unknown" -> LicenseState.NetworkError // server ne status hi nahi diya (error response)
            else -> {
                // rejected / blocked / expired / revoked / koi bhi naya status: FAIL-CLOSED.
                // Token hata do taaki baaki screens (isAllowed) bhi turant band ho jayein.
                prefs(ctx).edit().remove("token").apply()
                LicenseState.Rejected
            }
        }
    }

    // ---------------- Internals ----------------

    // "floor" watermark ab value + uska HMAC saath rakhte hain (dono EncryptedSharedPreferences
    // ke andar, jo khud bhi encrypted hai). Agar koi file edit karke sirf number badal de,
    // signature match nahi hoga aur hum floor=0 maan lenge (yaani sabse safe/strict case),
    // is se koi fayda nahi uthaya ja sakta.
    private fun readFloor(p: android.content.SharedPreferences): Long {
        val v = p.getLong("floor_v", 0L)
        val sig = p.getString("floor_sig", null) ?: return 0L
        return if (sig == sign("floor:$v")) v else 0L
    }

    private fun writeFloor(p: android.content.SharedPreferences, value: Long) {
        p.edit().putLong("floor_v", value).putString("floor_sig", sign("floor:$value")).apply()
    }

    // ---------------- Offline timer: phone ki date/time se independent ----------------
    // Last server-approved check ke baad ka time SystemClock.elapsedRealtime se naapte hain.
    // Wall-clock (date) badalne se ye nahi badalta. Restart par reset hota hai, isliye
    // BOOT_COUNT badle to online verify zaroori.
    private fun bootCount(ctx: Context): Int = try {
        Settings.Global.getInt(ctx.contentResolver, Settings.Global.BOOT_COUNT)
    } catch (e: Exception) {
        -1
    }

    private fun writeAnchor(ctx: Context, p: android.content.SharedPreferences, ttlSec: Long) {
        val boot = bootCount(ctx)
        val el = android.os.SystemClock.elapsedRealtime()
        p.edit()
            .putInt("anc_boot", boot)
            .putLong("anc_el", el)
            .putLong("anc_ttl", ttlSec)
            .putString("anc_sig", sign("anc:$boot:$el:$ttlSec"))
            .apply()
    }

    /** Offline ke kitne second bache. null = pehle online verify karna padega. */
    private fun offlineLeft(ctx: Context, p: android.content.SharedPreferences): Long? {
        val sig = p.getString("anc_sig", null) ?: return null
        val boot = p.getInt("anc_boot", -2)
        val el = p.getLong("anc_el", -1L)
        val ttl = p.getLong("anc_ttl", 0L)
        if (sig != sign("anc:$boot:$el:$ttl")) return null      // tampered
        if (bootCount(ctx) != boot) return null                 // phone restart hua
        val used = android.os.SystemClock.elapsedRealtime() - el
        if (used < 0) return null                               // timer peeche = restart (BOOT_COUNT na mile tab bhi)
        val left = ttl - used / 1000
        return if (left > 0) left else null
    }

    private fun post(path: String, json: JSONObject): JSONObject? {
        return try {
            val req = Request.Builder()
                .url(BASE_URL + path)
                .post(json.toString().toRequestBody("application/json".toMediaType()))
                .build()
            http.newCall(req).execute().use { r ->
                val t = r.body?.string()
                if (t.isNullOrEmpty()) null else JSONObject(t)
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun wipeAndBlock(ctx: Context, reason: String): LicenseState {
        prefs(ctx).edit().remove("token").remove("floor_v").remove("floor_sig").apply()
        return LicenseState.Blocked(reason)
    }

    private fun randomNonce(): String {
        val b = ByteArray(10)
        SecureRandom().nextBytes(b)
        return b.joinToString("") { "%02x".format(it) } // 20 chars
    }

    private fun b64u(s: String): ByteArray =
        Base64.decode(s, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    private fun verifyToken(token: String): JSONObject? = try {
        val parts = token.split('.')
        if (parts.size != 3) null
        else {
            val header = JSONObject(String(b64u(parts[0])))
            if (header.optString("alg") != "ES256") null // algorithm pinning
            else {
                val der = p1363ToDer(b64u(parts[2]))
                val sig = Signature.getInstance("SHA256withECDSA")
                sig.initVerify(publicKey)
                sig.update("${parts[0]}.${parts[1]}".toByteArray())
                if (der != null && sig.verify(der)) JSONObject(String(b64u(parts[1]))) else null
            }
        }
    } catch (e: Exception) {
        null
    }

    // Server signature r||s (64 bytes) deta hai, Android ko DER chahiye
    private fun p1363ToDer(sig: ByteArray): ByteArray? {
        if (sig.size != 64) return null
        fun derInt(i: ByteArray): ByteArray {
            var s = 0
            while (s < i.size - 1 && i[s] == 0.toByte()) s++
            var v = i.copyOfRange(s, i.size)
            if (v[0] < 0) v = byteArrayOf(0) + v
            return byteArrayOf(0x02, v.size.toByte()) + v
        }
        val r = derInt(sig.copyOfRange(0, 32))
        val s = derInt(sig.copyOfRange(32, 64))
        return byteArrayOf(0x30, (r.size + s.size).toByte()) + r + s
    }
}
