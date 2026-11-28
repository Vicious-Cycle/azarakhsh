package com.example.core.net

import java.io.ByteArrayOutputStream
import java.util.concurrent.ConcurrentHashMap
import kotlin.random.Random

/**
 * Client-side DPI evasion for the TLS leg phone -> Cloudflare edge (pure Kotlin, no Android / OkHttp types,
 * so it is unit-testable on a plain JVM).
 *
 * What a censor's DPI box does on that leg: it looks at the FIRST TLS record of a connection (the ClientHello),
 * reads the SNI out of it and drops / throttles the flow when the name is on a list. Cheap boxes do not
 * reassemble TCP segments and do not reassemble TLS records. Every mode below hides the SNI from such a parser
 * while the real server (Cloudflare) still sees a perfectly valid handshake:
 *
 *  - TCP    : the ClientHello is written as many small TCP segments (random sizes, tiny pauses).
 *  - SNI    : segment boundaries are placed INSIDE the host name (and right after the record header), so no
 *             single segment contains the whole name.
 *  - REC    : the ClientHello handshake message is re-framed into several TLS records (RFC 8446 5.1 allows a
 *             handshake message to span records); a parser that only reads the first record never sees the SNI.
 *  - COMBO  : REC + every record header sent as its own TCP segment + cuts inside the host name. Strongest.
 *  - OFF    : untouched.
 *
 * Nothing after the first record is changed, so throughput is not affected.
 */
object DpiEvasion {

    enum class Mode(val code: String) {
        OFF("off"), TCP("tcp"), SNI("sni"), REC("rec"), COMBO("combo");

        companion object {
            fun fromCode(c: String?): Mode? = entries.firstOrNull { it.code.equals(c?.trim(), ignoreCase = true) }
        }
    }

    /** One chunk to put on the wire, followed by a pause (ms) before the next one. */
    class Piece(val bytes: ByteArray, val pauseAfterMs: Long)

    // ---------------------------------------------------------------- endpoint spec: "front.sni|dpi=combo"

    const val AUTO = "auto"

    /** [sni] = name to put in the TLS SNI ("" = the worker's own host); [dpi] = mode code, [AUTO] or null (legacy). */
    data class Spec(val sni: String, val dpi: String?)

    fun parseSpec(raw: String?): Spec {
        val s = raw.orEmpty().trim()
        if (s.isEmpty()) return Spec("", null)
        val parts = s.split('|')
        var sni = parts[0].trim()
        var dpi: String? = null
        for (i in 1 until parts.size) {
            val p = parts[i].trim()
            if (p.startsWith("dpi=", ignoreCase = true)) dpi = p.substring(4).trim().lowercase().ifBlank { null }
        }
        if (dpi != null && dpi != AUTO && Mode.fromCode(dpi) == null) dpi = null
        // a bare "dpi=..." with no host in front
        if (sni.startsWith("dpi=", ignoreCase = true)) {
            dpi = sni.substring(4).trim().lowercase().takeIf { it == AUTO || Mode.fromCode(it) != null }
            sni = ""
        }
        return Spec(sni, dpi)
    }

    fun buildSpec(sni: String, dpi: String): String = if (sni.isBlank()) "dpi=$dpi" else "${sni.trim()}|dpi=$dpi"

    // ---------------------------------------------------------------- adaptive memory (dpi=auto)

    /** Order tried by "auto": strongest first, plain TLS last. */
    val ladder: List<Mode> = listOf(Mode.COMBO, Mode.SNI, Mode.REC, Mode.OFF)

    private class AutoState(@Volatile var index: Int = 0, @Volatile var fails: Int = 0, @Volatile var good: Boolean = false)

    private val memory = ConcurrentHashMap<String, AutoState>()

    /** Mode "auto" should use right now for this route (ip:port|sni). */
    fun autoMode(routeKey: String): Mode = ladder[(memory[routeKey]?.index ?: 0).coerceIn(0, ladder.size - 1)]

    /**
     * Feed back the outcome of an attempt. A mode that worked is pinned; a mode that failed twice in a row
     * (before the WebSocket opened) moves the route one step down the ladder.
     */
    fun report(routeKey: String, used: Mode, ok: Boolean) {
        val st = memory.getOrPut(routeKey) { AutoState() }
        synchronized(st) {
            val cur = ladder[st.index.coerceIn(0, ladder.size - 1)]
            if (used != cur) return          // stale result from an earlier attempt
            if (ok) {
                st.fails = 0; st.good = true
            } else {
                st.fails++
                if (st.fails >= 2) {
                    st.fails = 0; st.good = false
                    st.index = (st.index + 1) % ladder.size
                }
            }
        }
    }

    fun forgetAll() = memory.clear()

    // ---------------------------------------------------------------- ClientHello parsing

    /** Absolute offset / length of the host name bytes inside a complete ClientHello record, or null. */
    fun findSni(rec: ByteArray): Pair<Int, Int>? = runCatching {
        if (rec.size < 48 || rec[0].toInt() != 0x16 || rec[5].toInt() != 0x01) return null
        var p = 5 + 4 + 2 + 32
        p += 1 + (rec[p].toInt() and 0xFF)
        p += 2 + u16(rec, p)
        p += 1 + (rec[p].toInt() and 0xFF)
        val extEnd = p + 2 + u16(rec, p); p += 2
        while (p + 4 <= extEnd && p + 4 <= rec.size) {
            val type = u16(rec, p); val len = u16(rec, p + 2); p += 4
            if (type == 0) {
                val q = p + 2                          // list length
                if (q + 3 > rec.size) return null
                val nameLen = u16(rec, q + 1)
                val start = q + 3
                if (nameLen <= 0 || start + nameLen > rec.size) return null
                return start to nameLen
            }
            p += len
        }
        null
    }.getOrNull()

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    // ---------------------------------------------------------------- fragmentation plans

    /**
     * Cut positions (absolute offsets inside [rec], strictly increasing, each in 1 until rec.size) that put
     * the host name in at least two pieces. Falls back to a mid-record cut when no SNI is found.
     */
    private fun sniCuts(rec: ByteArray, rnd: Random, includeHeaderCut: Boolean): List<Int> {
        val cuts = sortedSetOf<Int>()
        val sni = findSni(rec)
        if (sni != null) {
            val (start, len) = sni
            if (includeHeaderCut) cuts += 5
            if (len >= 3) {
                val a = start + rnd.nextInt(1, len / 2 + 1)
                val b = start + rnd.nextInt(len / 2 + 1, len)
                cuts += a; cuts += b
            } else {
                cuts += start + 1.coerceAtMost(len - 1).coerceAtLeast(0)
            }
            // a cut just before the name too: the extension header and the name do not share a segment
            if (start > 12) cuts += start - rnd.nextInt(1, 4)
        } else {
            cuts += rnd.nextInt(5, (rec.size / 2).coerceAtLeast(6))
        }
        return cuts.filter { it in 1 until rec.size }
    }

    private fun splitAt(data: ByteArray, cuts: List<Int>): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        var prev = 0
        for (c in cuts) {
            if (c <= prev || c >= data.size) continue
            out += data.copyOfRange(prev, c); prev = c
        }
        out += data.copyOfRange(prev, data.size)
        return out
    }

    /** Re-frame one handshake record into several records cut at [payloadCuts] (offsets inside the payload). */
    private fun reframe(rec: ByteArray, payloadCuts: List<Int>): List<ByteArray> {
        val payload = rec.copyOfRange(5, rec.size)
        val parts = splitAt(payload, payloadCuts.filter { it in 1 until payload.size })
        return parts.map { part ->
            val r = ByteArray(5 + part.size)
            r[0] = rec[0]; r[1] = rec[1]; r[2] = rec[2]
            r[3] = (part.size ushr 8).toByte(); r[4] = (part.size and 0xFF).toByte()
            System.arraycopy(part, 0, r, 5, part.size)
            r
        }
    }

    /**
     * Turn the first (complete) TLS record into the pieces to send. Concatenating the piece bytes always yields
     * a valid TLS byte stream that decodes to the identical handshake message.
     */
    fun plan(rec: ByteArray, mode: Mode, rnd: Random = Random.Default): List<Piece> {
        fun pause() = rnd.nextLong(2, 11)
        return when (mode) {
            Mode.OFF -> listOf(Piece(rec, 0))
            Mode.TCP -> {
                val out = ArrayList<Piece>()
                var cur = 0
                while (cur < rec.size) {
                    val n = (if (cur == 0) rnd.nextInt(2, 9) else rnd.nextInt(14, 40)).coerceAtMost(rec.size - cur)
                    out += Piece(rec.copyOfRange(cur, cur + n), if (cur + n < rec.size) pause() else 0)
                    cur += n
                }
                out
            }
            Mode.SNI -> {
                val parts = splitAt(rec, sniCuts(rec, rnd, includeHeaderCut = true))
                parts.mapIndexed { i, p -> Piece(p, if (i < parts.size - 1) pause() else 0) }
            }
            Mode.REC -> {
                val cuts = sniCuts(rec, rnd, includeHeaderCut = false).map { it - 5 }
                val records = reframe(rec, cuts)
                records.mapIndexed { i, r -> Piece(r, if (i < records.size - 1) pause() else 0) }
            }
            Mode.COMBO -> {
                val cuts = sniCuts(rec, rnd, includeHeaderCut = false).map { it - 5 }
                val records = reframe(rec, cuts)
                val out = ArrayList<Piece>()
                records.forEachIndexed { i, r ->
                    val last = i == records.size - 1
                    // header alone, then the body: a parser needs two segments before it even sees the length + data
                    out += Piece(r.copyOfRange(0, 5), pause())
                    val body = r.copyOfRange(5, r.size)
                    if (body.size >= 2 && !last) {
                        val mid = rnd.nextInt(1, body.size)
                        out += Piece(body.copyOfRange(0, mid), pause())
                        out += Piece(body.copyOfRange(mid, body.size), pause())
                    } else {
                        out += Piece(body, 0)
                    }
                }
                // the very last piece never waits
                if (out.isNotEmpty()) out[out.size - 1] = Piece(out.last().bytes, 0)
                out
            }
        }
    }

    // ---------------------------------------------------------------- stream shaper (first TLS record only)

    /**
     * Sits in front of a socket output stream. Buffers until the first TLS record is complete, then returns the
     * pieces to send. Anything that is not a TLS ClientHello (plain ws://, odd stacks) is passed through unchanged
     * and the shaper switches itself off.
     */
    class Shaper(private val mode: Mode, private val rnd: Random = Random.Default) {
        private val buf = ByteArrayOutputStream()
        @Volatile var finished = mode == Mode.OFF
            private set

        sealed class Result {
            object Hold : Result()                                  // keep buffering, write nothing yet
            class Raw(val bytes: ByteArray) : Result()              // write as is
            class Pieces(val pieces: List<Piece>, val tail: ByteArray) : Result()
        }

        fun feed(b: ByteArray, off: Int, len: Int): Result {
            if (finished) return Result.Raw(b.copyOfRange(off, off + len))
            buf.write(b, off, len)
            val cur = buf.toByteArray()
            if (cur.size >= 1 && cur[0].toInt() != 0x16) return release(cur)
            if (cur.size >= 2 && cur[1].toInt() != 0x03) return release(cur)
            if (cur.size >= 6 && cur[5].toInt() != 0x01) return release(cur)
            if (cur.size < 5) return Result.Hold
            val recLen = u16(cur, 3)
            if (recLen < 40 || recLen > 16_000) return release(cur)
            val total = 5 + recLen
            if (cur.size < total) return Result.Hold
            finished = true
            buf.reset()
            val rec = cur.copyOfRange(0, total)
            val tail = cur.copyOfRange(total, cur.size)
            return Result.Pieces(plan(rec, mode, rnd), tail)
        }

        private fun release(cur: ByteArray): Result {
            finished = true
            buf.reset()
            return Result.Raw(cur)
        }
    }
}
