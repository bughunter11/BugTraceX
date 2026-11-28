package com.bugtracex.app.gate

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.util.Base64
import androidx.activity.compose.BackHandler
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.app.NotificationCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.lifecycleScope
import com.bugtracex.app.MainActivity
import com.bugtracex.app.R
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject

// TGGATE: BugTraceX Telegram gate = 2 channels (ch1, ch2) + 1 group.
// Flow: Telegram Gate -> Admin Approval (LicenseGate / Zoho) -> Main app.
// Islandify ke TelegramGate.kt ka copy; server ek hi hai, bas app=bugtressx se alag config chalta hai.

enum class GateResult { OK, PENDING, NOT_MEMBER, ERROR }

data class GateStatus(
    val result: GateResult,
    val ch1: Boolean = false,
    val ch2: Boolean = false,
    val group: Boolean = false,
    val longPoll: Boolean = false
)

/** Jo entities missing hain: "ch1" / "ch2" / "group" */
internal fun missingKeys(s: GateStatus): List<String> = buildList {
    if (!s.ch1) add("ch1")
    if (!s.ch2) add("ch2")
    if (!s.group) add("group")
}

// ---------------------------------------------------------------- language
object GateLang {
    private const val KEY = "hi_v1"
    val hindi = MutableStateFlow(false)

    private fun prefs(ctx: Context) =
        ctx.applicationContext.getSharedPreferences("tg_gate_btx_lang", Context.MODE_PRIVATE)

    fun load(ctx: Context) { hindi.value = prefs(ctx).getBoolean(KEY, false) }
    fun isHindi(ctx: Context): Boolean = prefs(ctx).getBoolean(KEY, false)

    fun set(ctx: Context, on: Boolean) {
        hindi.value = on
        prefs(ctx).edit().putBoolean(KEY, on).apply()
    }
}

// ---------------------------------------------------------------- texts: p(hi, English, Hindi)
internal object GateText {
    private fun p(hi: Boolean, en: String, hin: String) = if (hi) hin else en

    fun toggleLabel() = "हिन्दी"
    fun lockTitle(hi: Boolean) = p(hi, "BugTraceX is locked", "BugTraceX लॉक हो गया")
    fun joinTitle(hi: Boolean) = p(hi, "Join the BugTraceX community", "BugTraceX कम्युनिटी से जुड़ें")
    fun joinSub(hi: Boolean) = p(
        hi,
        "BugTraceX is free. In return, just stay in our two Telegram channels and the discussion group.",
        "BugTraceX मुफ़्त है। बदले में बस इतना: दोनों Telegram चैनल और डिस्कशन ग्रुप से जुड़े रहें।"
    )

    /** k = ch1 / ch2 / group */
    fun label(hi: Boolean, k: String) = when (k) {
        "ch1" -> p(hi, "Channel 1 (Zyron official)", "चैनल 1 (Zyron official)")
        "ch2" -> p(hi, "Channel 2 (BugTraceX updates)", "चैनल 2 (BugTraceX अपडेट)")
        else -> p(hi, "Discussion group", "डिस्कशन ग्रुप")
    }

    fun shortName(hi: Boolean, k: String) = when (k) {
        "ch1" -> p(hi, "Channel 1", "चैनल 1")
        "ch2" -> p(hi, "Channel 2", "चैनल 2")
        else -> p(hi, "the group", "ग्रुप")
    }

    private fun names(hi: Boolean, keys: List<String>) = keys.joinToString(", ") { shortName(hi, it) }

    fun rowSub(hi: Boolean, ok: Boolean, locked: Boolean) = when {
        ok -> p(hi, "Joined", "जुड़ चुके हैं")
        locked -> p(hi, "You left, please rejoin", "आपने छोड़ दिया, दोबारा जुड़ें")
        else -> p(hi, "Not joined yet", "जुड़ना बाकी है")
    }

    fun join(hi: Boolean) = p(hi, "Join", "जुड़ें")
    fun joined(hi: Boolean) = p(hi, "Joined", "जुड़ चुके")
    fun btn(hi: Boolean, working: Boolean, bound: Boolean) = when {
        working -> p(hi, "Verifying...", "वेरिफ़ाई हो रहा है...")
        bound -> p(hi, "Check again", "दोबारा जाँचें")
        else -> p(hi, "Verify with Telegram", "Telegram से वेरिफ़ाई करें")
    }

    /** key = missing:ch1,group / reset / err / wait */
    fun msg(hi: Boolean, key: String): String {
        if (key.startsWith("missing:")) {
            val list = key.removePrefix("missing:").split(",").filter { it.isNotEmpty() }
            val n = names(hi, list)
            return p(hi, "You still need to join: ${n}. Then tap Check again.",
                "अभी जॉइन करना बाकी है: ${n}। फिर दोबारा जाँचें दबाएँ।")
        }
        return when (key) {
            "reset" -> p(hi,
                "We could not find your record on the server. Tap Verify with Telegram again and press Start in the bot.",
                "सर्वर पर आपका रिकॉर्ड नहीं मिला। Telegram से वेरिफ़ाई करें फिर दबाएँ और बॉट में Start दबाएँ।")
            "err" -> p(hi, "Could not connect to the server. Check your internet and try again.",
                "सर्वर से कनेक्ट नहीं हो पाया। इंटरनेट जाँचकर दोबारा कोशिश करें।")
            "wait" -> p(hi, "Did you press Start in the bot? Press it and come back, or tap Verify again.",
                "क्या आपने बॉट में Start दबाया? दबाकर वापस आएँ, या दोबारा वेरिफ़ाई दबाएँ।")
            else -> key
        }
    }

    fun howTitle(hi: Boolean) = p(hi, "How it works", "यह कैसे काम करता है")
    fun how(hi: Boolean) = p(hi,
        "1. Tap Join above for both channels and the group.\n" +
            "2. Tap Verify with Telegram, press Start in the bot, then come back.\n" +
            "3. Then comes the admin approval step, and after that the app opens.",
        "1. ऊपर दोनों चैनल और ग्रुप के लिए जुड़ें दबाएँ।\n" +
            "2. Telegram से वेरिफ़ाई करें दबाएँ, बॉट में Start दबाएँ और वापस आएँ।\n" +
            "3. उसके बाद एडमिन अप्रूवल का स्टेप आएगा, फिर ऐप खुल जाएगा।")
    fun botTitle(hi: Boolean) = p(hi, "What the bot can see", "बॉट क्या देखता है")
    fun bot(hi: Boolean) = p(hi,
        "Only your Telegram user ID and whether you are in the channels and the group. " +
            "The bot cannot see your chats, phone number or contacts.",
        "सिर्फ़ आपकी Telegram यूज़र ID और यह कि आप चैनल/ग्रुप में हैं या नहीं। " +
            "आपकी चैट, फ़ोन नंबर या कॉन्टैक्ट बॉट को नहीं दिखते।")
    fun leaveTitle(hi: Boolean) = p(hi, "What if I leave later?", "बाद में छोड़ दिया तो?")
    fun leave(hi: Boolean) = p(hi,
        "If you leave any one of the two channels or the group, BugTraceX locks right away and tells you what you left. " +
            "Rejoin and it unlocks instantly. No new setup needed.",
        "दोनों चैनल या ग्रुप में से कोई भी एक छोड़ते ही BugTraceX तुरंत लॉक हो जाएगा और यहीं बताएगा कि क्या छोड़ा। " +
            "दोबारा जॉइन करते ही तुरंत अनलॉक हो जाएगा, नया सेटअप नहीं करना पड़ेगा।")

    /** [code] = expired / pending / left:ch1,group */
    fun reason(code: String?, hi: Boolean): String? {
        if (code == null) return null
        val why = when {
            code == "expired" -> p(hi, "Could not verify with the server (no internet, or the server is down).",
                "सर्वर से वेरिफ़ाई नहीं हो पाया (इंटरनेट नहीं है या सर्वर बंद है)।")
            code == "pending" -> p(hi, "Your verification has expired (no record found on the server).",
                "आपका वेरिफ़िकेशन एक्सपायर हो गया (सर्वर पर रिकॉर्ड नहीं मिला)।")
            code.startsWith("left:") -> {
                val n = names(hi, code.removePrefix("left:").split(",").filter { it.isNotEmpty() })
                p(hi, "You left on Telegram: ${n}.", "आपने Telegram पर छोड़ दिया: ${n}।")
            }
            else -> return code
        }
        val tail = if (code == "expired")
            p(hi, " Turn on the internet and tap Check again.", " इंटरनेट चालू करके दोबारा जाँचें दबाएँ।")
        else
            p(hi,
                " You need to stay in the community to use BugTraceX, so it locked itself." +
                    " Rejoin and it will turn back on instantly.",
                " BugTraceX चलाने के लिए कम्युनिटी में बने रहना ज़रूरी है, इसलिए BugTraceX अपने-आप लॉक हो गया।" +
                    " दोबारा जॉइन करें, तुरंत वापस चालू हो जाएगा।")
        return why + tail
    }
}

// ---------------------------------------------------------------- state
/** MainActivity (gate host) isse padhta hai. ok=false -> gate screen. */
object GateState {
    val ok = MutableStateFlow(false)
    /** Text nahi, code: expired / pending / left:ch1,ch2,group. Text GateText.reason se. */
    val reason = MutableStateFlow<String?>(null)
    val ch1Ok = MutableStateFlow(false)
    val ch2Ok = MutableStateFlow(false)
    val groupOk = MutableStateFlow(false)
    @Volatile private var inited = false

    fun init(ctx: Context) {
        if (inited) return
        inited = true
        GateLang.load(ctx)
        val good = TelegramGate.isOk(ctx)
        ok.value = good
        if (!good) {
            reason.value = TelegramGate.savedReason(ctx)
            ch1Ok.value = TelegramGate.savedCh1(ctx)
            ch2Ok.value = TelegramGate.savedCh2(ctx)
            groupOk.value = TelegramGate.savedGroup(ctx)
        }
    }

    fun unlock() { reason.value = null; ok.value = true }
}

/**
 * Background me membership dekhta rehta hai (Islandify wala pattern).
 * - Server ka saaf "not_member" (3 me se koi bhi ek chhoda) -> turant lock + wajah + notification.
 * - Server band / internet nahi (ERROR) -> kisi ko lock nahi.
 * - Lock ke baad bhi chalta hai: sab join karte hi turant unlock.
 */
object GateWatcher {
    private const val FG_MS = 1000L
    private const val BG_MS = 2000L
    private const val LOCKED_MS = 1000L
    private const val LP_GAP_MS = 100L
    private const val ERR_MS = 3000L
    /** 0 = server band / internet na ho to status wahi rehta hai. >0 = itne ms se server nahi mila to lock. */
    private const val OFFLINE_LOCK_MS = 0L
    private const val PENDING_LOCK_AFTER = 3
    private val wake = Channel<Unit>(Channel.CONFLATED)
    @Volatile private var lastGoodAt = System.currentTimeMillis()

    fun kick() { wake.trySend(Unit) }

    @Volatile var foreground = false
    private var job: Job? = null
    private var pendingStreak = 0

    fun start(ctx: Context) {
        val app = ctx.applicationContext
        GateState.init(app)
        if (job?.isActive == true) return
        job = CoroutineScope(SupervisorJob() + Dispatchers.Default).launch {
            while (true) {
                var wait = if (foreground) FG_MS else BG_MS
                try {
                    if (TelegramGate.code(app) != null) {
                        val locked = !GateState.ok.value
                        val s = TelegramGate.check(app, longPoll = true)
                        handle(app, s)
                        wait = when {
                            s.result == GateResult.ERROR -> ERR_MS
                            locked -> LOCKED_MS
                            s.longPoll -> LP_GAP_MS
                            else -> wait
                        }
                    } else if (GateState.ok.value) {
                        lock(app, GateStatus(GateResult.PENDING), keepCode = false)
                    }
                } catch (e: Exception) {
                    wait = ERR_MS
                }
                withTimeoutOrNull(wait) { wake.receive() }
            }
        }
    }

    private fun handle(app: Context, s: GateStatus) {
        val wasOk = GateState.ok.value
        when (s.result) {
            GateResult.OK -> {
                pendingStreak = 0
                lastGoodAt = System.currentTimeMillis()
                TelegramGate.setOk(app)
                GateState.ch1Ok.value = true
                GateState.ch2Ok.value = true
                GateState.groupOk.value = true
                if (!wasOk) GateState.unlock()
            }
            GateResult.NOT_MEMBER -> {
                pendingStreak = 0
                GateState.ch1Ok.value = s.ch1
                GateState.ch2Ok.value = s.ch2
                GateState.groupOk.value = s.group
                if (wasOk) lock(app, s, keepCode = true)
            }
            GateResult.PENDING -> {
                if (wasOk) {
                    pendingStreak++
                    if (pendingStreak >= PENDING_LOCK_AFTER) lock(app, s, keepCode = false)
                }
            }
            GateResult.ERROR -> {
                if (wasOk && OFFLINE_LOCK_MS > 0 && System.currentTimeMillis() - lastGoodAt > OFFLINE_LOCK_MS)
                    lock(app, s, keepCode = true, expired = true)
            }
        }
    }

    private fun lock(app: Context, s: GateStatus, keepCode: Boolean, expired: Boolean = false) {
        val code = when {
            expired -> "expired"
            s.result == GateResult.PENDING -> "pending"
            else -> "left:" + missingKeys(s).joinToString(",")
        }
        TelegramGate.lock(app, code, s.ch1, s.ch2, s.group, keepCode)
        GateState.ch1Ok.value = s.ch1
        GateState.ch2Ok.value = s.ch2
        GateState.groupOk.value = s.group
        GateState.reason.value = code
        GateState.ok.value = false   // app me gate screen
        notify(app, code)
    }

    private fun notify(ctx: Context, code: String) {
        runCatching {
            val hi = GateLang.isHindi(ctx)
            val text = GateText.reason(code, hi) ?: return@runCatching
            val nm = ctx.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel("bx_gate_lock", "BugTraceX lock", NotificationManager.IMPORTANCE_HIGH)
            )
            val open = PendingIntent.getActivity(
                ctx, 1,
                Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val n = NotificationCompat.Builder(ctx, "bx_gate_lock")
                .setSmallIcon(R.drawable.ic_bug_shield)
                .setContentTitle(GateText.lockTitle(hi))
                .setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setContentIntent(open)
                .setAutoCancel(true)
                .build()
            nm.notify(78, n)
        }
    }
}

// ---------------------------------------------------------------- server + signature
// Bot-keep server ECDSA se sign karke jawab deta hai. BugTraceX: app=bugtressx, signed msg v4.
object TelegramGate {
    const val CH1_URL = "https://t.me/Zyron_Official_26"
    const val CH2_URL = "https://t.me/TraceBugX"
    const val GROUP_URL = "https://t.me/BugTraceXChat"
    private const val SERVER = "https://k3gy9e.bot-keep.xyz"
    private const val BOT = "Islandify_Verification_bot"
    private const val APP = "bugtressx"

    /** Server ki ECDSA P-256 PUBLIC key (Islandify wali hi, ek hi server key). */
    private const val PUBKEY_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4+eKIbl6WIy4lwYxjjMFPsgkqXs+7uqVRHukWLnPsuSbRbdLz+fRYMuDb+eMsBA+NMaY9nwbcp2MuSq7iBLojA=="

    private const val PREFS = "tg_gate_btx"
    private const val KEY_OK = "verified_v1"
    private const val KEY_CODE = "code_v1"
    private const val KEY_TOK = "tok_v1"
    private const val KEY_REASON = "reason_v1"
    private const val KEY_C1 = "c1_v1"
    private const val KEY_C2 = "c2_v1"
    private const val KEY_GR = "gr_v1"
    private const val KEY_BOUND = "bound_v1"

    private val sigRequired: Boolean get() = PUBKEY_B64.isNotEmpty()

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun code(ctx: Context): String? = prefs(ctx).getString(KEY_CODE, null)
    fun bound(ctx: Context): Boolean = prefs(ctx).getBoolean(KEY_BOUND, false) && code(ctx) != null
    fun savedReason(ctx: Context): String? = prefs(ctx).getString(KEY_REASON, null)
    fun savedCh1(ctx: Context): Boolean = prefs(ctx).getBoolean(KEY_C1, false)
    fun savedCh2(ctx: Context): Boolean = prefs(ctx).getBoolean(KEY_C2, false)
    fun savedGroup(ctx: Context): Boolean = prefs(ctx).getBoolean(KEY_GR, false)

    /** Sirf flag nahi: signed token bhi valid hona chahiye. */
    fun isOk(ctx: Context): Boolean {
        val p = prefs(ctx)
        val code = p.getString(KEY_CODE, null) ?: return false
        if (!p.getBoolean(KEY_OK, false)) return false
        if (!sigRequired) return true
        val t = p.getString(KEY_TOK, null)?.split("|") ?: return false
        if (t.size != 3) return false
        val ts = t[0].toLongOrNull() ?: return false
        return verify("v4|$APP|ok|1|1|1|$code|${t[1]}|$ts", t[2])
    }

    fun setOk(ctx: Context) {
        prefs(ctx).edit().putBoolean(KEY_OK, true).remove(KEY_REASON).apply()
    }

    fun lock(ctx: Context, reason: String, c1: Boolean, c2: Boolean, gr: Boolean, keepCode: Boolean) {
        val e = prefs(ctx).edit()
            .remove(KEY_OK).remove(KEY_TOK)
            .putString(KEY_REASON, reason)
            .putBoolean(KEY_C1, c1).putBoolean(KEY_C2, c2).putBoolean(KEY_GR, gr)
        if (!keepCode) e.remove(KEY_CODE).remove(KEY_BOUND)
        e.apply()
    }

    fun clear(ctx: Context) {
        prefs(ctx).edit().remove(KEY_OK).remove(KEY_CODE).remove(KEY_TOK).remove(KEY_BOUND).apply()
    }

    private fun rnd(n: Int): String {
        val chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        val r = SecureRandom()
        return buildString { repeat(n) { append(chars[r.nextInt(chars.length)]) } }
    }

    /** BugTraceX code hamesha "bx_" se shuru hota hai (server isse Islandify se alag pehchanta hai). */
    fun newCode(ctx: Context): String {
        val c = "bx_" + rnd(24)
        prefs(ctx).edit().putString(KEY_CODE, c).remove(KEY_OK).remove(KEY_TOK).remove(KEY_BOUND).apply()
        return c
    }

    fun botLink(code: String) = "https://t.me/$BOT?start=$code"

    internal fun open(ctx: Context, url: String): Boolean = try {
        ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        true
    } catch (e: Exception) {
        false
    }

    private fun verify(msg: String, sigB64: String): Boolean = try {
        val pub = KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(Base64.decode(PUBKEY_B64, Base64.DEFAULT)))
        val s = Signature.getInstance("SHA256withECDSA")
        s.initVerify(pub)
        s.update(msg.toByteArray(Charsets.UTF_8))
        s.verify(Base64.decode(sigB64, Base64.DEFAULT))
    } catch (e: Exception) {
        false
    }

    private fun b(v: Boolean) = if (v) 1 else 0

    /**
     * Server se status. Signature + nonce match hona chahiye, warna ERROR (kabhi OK nahi).
     * ERROR par kisi ko lock nahi hota. longPoll=true: status badalte hi server turant jawab deta hai.
     */
    suspend fun check(ctx: Context, longPoll: Boolean = false): GateStatus = withContext(Dispatchers.IO) {
        val code = code(ctx) ?: return@withContext GateStatus(GateResult.PENDING)
        val nonce = rnd(16)
        var c: HttpURLConnection? = null
        try {
            val url = "$SERVER/check?app=$APP&code=$code&n=$nonce&v=4" + if (longPoll) "&wait=20" else ""
            c = URL(url).openConnection() as HttpURLConnection
            c.connectTimeout = 6000
            c.readTimeout = if (longPoll) 30000 else 8000
            c.useCaches = false
            if (c.responseCode != 200) return@withContext GateStatus(GateResult.ERROR)
            val txt = c.inputStream.bufferedReader().use { it.readText() }
            val j = JSONObject(txt)
            val status = j.optString("status")
            val c1 = j.optBoolean("ch1")
            val c2 = j.optBoolean("ch2")
            val gr = j.optBoolean("group")
            val ts = j.optLong("ts")
            if (sigRequired) {
                val msg = "v4|$APP|$status|${b(c1)}|${b(c2)}|${b(gr)}|$code|$nonce|$ts"
                if (j.optString("nonce") != nonce || !verify(msg, j.optString("sig"))) {
                    return@withContext GateStatus(GateResult.ERROR)
                }
            }
            val lp = j.optBoolean("lp")
            val p = prefs(ctx)
            when (status) {
                "ok" -> {
                    if (!(c1 && c2 && gr)) return@withContext GateStatus(GateResult.ERROR)
                    val e = p.edit().putBoolean(KEY_BOUND, true)
                        .putBoolean(KEY_C1, true).putBoolean(KEY_C2, true).putBoolean(KEY_GR, true)
                    if (sigRequired) e.putString(KEY_TOK, "$ts|$nonce|${j.optString("sig")}")
                    e.apply()
                    GateStatus(GateResult.OK, true, true, true, lp)
                }
                "not_member" -> {
                    p.edit().putBoolean(KEY_BOUND, true)
                        .putBoolean(KEY_C1, c1).putBoolean(KEY_C2, c2).putBoolean(KEY_GR, gr).apply()
                    GateStatus(GateResult.NOT_MEMBER, c1, c2, gr, lp)
                }
                "pending" -> GateStatus(GateResult.PENDING, longPoll = lp)
                else -> GateStatus(GateResult.ERROR)
            }
        } catch (e: Exception) {
            GateStatus(GateResult.ERROR)
        } finally {
            runCatching { c?.disconnect() }
        }
    }
}

// ---------------------------------------------------------------- host + screen
/**
 * Poori app isse wrap hoti hai:  TelegramGateHost { LicenseGate { ...HomeScreen... } }
 * Gate OK nahi -> sirf gate screen (LicenseGate / Zoho tab tak start hi nahi hota).
 * Gate OK -> content (admin approval -> main app).
 */
@Composable
fun TelegramGateHost(content: @Composable () -> Unit) {
    val ctx = LocalContext.current
    GateState.init(ctx.applicationContext)
    val ok by GateState.ok.collectAsState()
    if (ok) content() else TelegramGateScreen(onDone = { GateState.unlock() })
}

@Composable
fun TelegramGateScreen(onDone: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val lockCode by GateState.reason.collectAsState()
    val c1Ok by GateState.ch1Ok.collectAsState()
    val c2Ok by GateState.ch2Ok.collectAsState()
    val grOk by GateState.groupOk.collectAsState()
    val hi by GateLang.hindi.collectAsState()
    BackHandler(enabled = true) { }

    var waiting by rememberSaveable { mutableStateOf(false) }
    var bound by rememberSaveable { mutableStateOf(TelegramGate.bound(ctx)) }
    // msgKey = missing:ch1,group / reset / err / wait  (bhasha badalte hi text badal jata hai)
    var msgKey by rememberSaveable { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var tick by remember { mutableIntStateOf(0) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { tick++ }

    suspend fun doCheck(): GateResult {
        busy = true
        val s = TelegramGate.check(ctx)
        busy = false
        when (s.result) {
            GateResult.OK -> {
                TelegramGate.setOk(ctx)
                GateState.ch1Ok.value = true
                GateState.ch2Ok.value = true
                GateState.groupOk.value = true
                onDone()
            }
            GateResult.NOT_MEMBER -> {
                bound = true
                GateState.ch1Ok.value = s.ch1
                GateState.ch2Ok.value = s.ch2
                GateState.groupOk.value = s.group
                msgKey = "missing:" + missingKeys(s).joinToString(",")
            }
            GateResult.PENDING -> {
                if (bound && !waiting) {
                    TelegramGate.clear(ctx)
                    bound = false
                    msgKey = "reset"
                }
            }
            GateResult.ERROR -> msgKey = "err"
        }
        return s.result
    }

    // Bot me Start dabane ka wait: har ~0.8 sec check, max ~75 sec
    LaunchedEffect(waiting) {
        if (!waiting) return@LaunchedEffect
        var tries = 0
        while (tries < 90) {
            delay(800)
            val r = doCheck()
            if (r != GateResult.PENDING) { waiting = false; return@LaunchedEffect }
            tries++
        }
        waiting = false
        msgKey = "wait"
    }

    // Telegram se wapas aane par (onResume) ek baar check
    LaunchedEffect(tick) {
        if (TelegramGate.code(ctx) != null && !waiting) doCheck()
    }

    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Box(
            Modifier.fillMaxSize().systemBarsPadding().padding(20.dp),
            contentAlignment = Alignment.Center
        ) {
            Column(
                Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                // Hindi toggle (default off = English)
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.End
                ) {
                    Text(GateText.toggleLabel(), style = MaterialTheme.typography.labelLarge)
                    Spacer(Modifier.width(8.dp))
                    Switch(checked = hi, onCheckedChange = { GateLang.set(ctx, it) })
                }

                // 1) LOCK KA KARAN
                GateText.reason(lockCode, hi)?.let {
                    Surface(
                        shape = RoundedCornerShape(28.dp),
                        color = MaterialTheme.colorScheme.errorContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(Modifier.padding(16.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Icon(Icons.Filled.Lock, null, tint = MaterialTheme.colorScheme.onErrorContainer)
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(GateText.lockTitle(hi), fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onErrorContainer)
                                Text(it, style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onErrorContainer)
                            }
                        }
                    }
                }

                // 2) JOIN CARD: 3 rows (ch1, ch2, group)
                Surface(
                    shape = RoundedCornerShape(28.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        Modifier.padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Text(GateText.joinTitle(hi), style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                        Text(GateText.joinSub(hi), style = MaterialTheme.typography.bodyMedium,
                            textAlign = TextAlign.Center)
                        Spacer(Modifier.height(2.dp))

                        GateRow(
                            GateText.label(hi, "ch1"), GateText.rowSub(hi, c1Ok, lockCode != null), c1Ok,
                            if (c1Ok) GateText.joined(hi) else GateText.join(hi)
                        ) { TelegramGate.open(ctx, TelegramGate.CH1_URL) }
                        GateRow(
                            GateText.label(hi, "ch2"), GateText.rowSub(hi, c2Ok, lockCode != null), c2Ok,
                            if (c2Ok) GateText.joined(hi) else GateText.join(hi)
                        ) { TelegramGate.open(ctx, TelegramGate.CH2_URL) }
                        GateRow(
                            GateText.label(hi, "group"), GateText.rowSub(hi, grOk, lockCode != null), grOk,
                            if (grOk) GateText.joined(hi) else GateText.join(hi)
                        ) { TelegramGate.open(ctx, TelegramGate.GROUP_URL) }

                        msgKey?.let {
                            Text(GateText.msg(hi, it), style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center)
                        }

                        Button(
                            onClick = {
                                msgKey = null
                                if (bound) {
                                    scope.launch { doCheck() }
                                } else {
                                    val code = TelegramGate.code(ctx) ?: TelegramGate.newCode(ctx)
                                    if (TelegramGate.open(ctx, TelegramGate.botLink(code))) waiting = true
                                }
                            },
                            enabled = !waiting && !busy,
                            modifier = Modifier.fillMaxWidth().height(52.dp)
                        ) {
                            Text(GateText.btn(hi, waiting || busy, bound))
                        }
                    }
                }

                // 3) DETAILS
                Surface(
                    shape = RoundedCornerShape(28.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(GateText.howTitle(hi), fontWeight = FontWeight.Bold)
                        Text(GateText.how(hi), style = MaterialTheme.typography.bodySmall)
                        Text(GateText.botTitle(hi), fontWeight = FontWeight.Bold)
                        Text(GateText.bot(hi), style = MaterialTheme.typography.bodySmall)
                        Text(GateText.leaveTitle(hi), fontWeight = FontWeight.Bold)
                        Text(GateText.leave(hi), style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}

@Composable
private fun GateRow(label: String, sub: String, ok: Boolean, joinLabel: String, onJoin: () -> Unit) {
    Row(
        Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Icon(
            if (ok) Icons.Filled.CheckCircle else Icons.Filled.Add,
            contentDescription = null,
            tint = if (ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
        )
        Column(Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.bodyLarge)
            Text(sub, style = MaterialTheme.typography.bodySmall,
                color = if (ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
        }
        FilledTonalButton(onClick = onJoin, enabled = !ok) { Text(joinLabel) }
    }
}

// ---------------------------------------------------------------- tool activities
/**
 * Scanner / Subfinder wagairah activities me: gate OK nahi ho to band, aur chalte-chalte lock ho jaye to turant band.
 * Use: onCreate me LicenseManager check ke baad  `if (!GateGuard.install(this)) return`
 */
object GateGuard {
    fun install(a: AppCompatActivity): Boolean {
        GateState.init(a.applicationContext)
        if (!GateState.ok.value) { a.finish(); return false }
        a.lifecycleScope.launch {
            GateState.ok.collect { if (!it) a.finish() }
        }
        return true
    }
}
