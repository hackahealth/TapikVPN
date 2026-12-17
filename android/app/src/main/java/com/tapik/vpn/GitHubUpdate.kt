package com.tapik.vpn

import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * New releases published in the GitHub repository (downloads/latest.json), through several mirrors.
 *
 * Filtered networks stall rather than refuse: short connect/read timeouts, a download that slows to almost
 * nothing moves on to the next mirror and continues from the bytes it has (HTTP Range), and the mirror that
 * worked last is tried first next time ([stateFile]).
 */
object GitHubUpdate {
    private const val REPO = "hackahealth/TapikVPN"
    private const val BRANCH = "main"
    private val MIRRORS = listOf(
        "https://raw.githubusercontent.com/$REPO/$BRANCH/downloads/",
        "https://github.com/$REPO/raw/$BRANCH/downloads/",
        "https://cdn.jsdelivr.net/gh/$REPO@$BRANCH/downloads/",
    )

    const val CONNECT_TIMEOUT_MS = 6_000
    const val READ_TIMEOUT_MS = 15_000
    const val STALL_WINDOW_MS = 12_000L
    const val STALL_RATE = 4 * 1024L          // bytes per second

    class Stalled(message: String) : Exception(message)

    /** The mirror that worked last first; the rest keep their order. */
    fun ordered(mirrors: List<String>, last: String?): List<String> =
        if (last != null && last in mirrors) listOf(last) + mirrors.filter { it != last } else mirrors

    private fun lastMirror(stateFile: File?): String? =
        try { stateFile?.takeIf { it.exists() }?.readText()?.trim()?.ifEmpty { null } } catch (e: Exception) { null }

    private fun remember(stateFile: File?, base: String) {
        try { stateFile?.writeText(base) } catch (e: Exception) { }
    }

    /**
     * Copies [input] to [out]; throws [Stalled] when the rate over the last [window] ms is below [minRate].
     * Returns the byte count after the copy.
     */
    fun copyWatched(input: java.io.InputStream, out: java.io.OutputStream, digest: MessageDigest, start: Long,
                    total: Long, progress: (Long, Long) -> Unit, window: Long = STALL_WINDOW_MS,
                    minRate: Long = STALL_RATE, clock: () -> Long = { System.nanoTime() / 1_000_000 }): Long {
        var done = start
        var markT = clock()
        var markN = done
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val n = try { input.read(buffer) } catch (e: java.net.SocketTimeoutException) { throw Stalled("no data") }
            if (n < 0) return done
            out.write(buffer, 0, n)
            digest.update(buffer, 0, n)
            done += n
            progress(done, total)
            val now = clock()
            if (now - markT >= window) {
                val rate = (done - markN) * 1000 / (now - markT)
                if (rate < minRate) throw Stalled("${rate / 1024} KB/s")
                markT = now
                markN = done
            }
        }
    }

    class Release(val version: String, val notes: String, val name: String, val sha256: String, val size: Long, val base: String)

    private fun open(url: String, timeout: Int = READ_TIMEOUT_MS): HttpURLConnection =
        (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = timeout
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "TapikVPN-updater")
            setRequestProperty("Cache-Control", "no-cache")
        }

    /** The newest Android release when it is newer than [current]; null when up to date. Throws when unreachable. */
    fun check(current: String, stateFile: File? = null, mirrors: List<String> = MIRRORS): Release? {
        val errors = ArrayList<String>()
        for (base in ordered(mirrors, lastMirror(stateFile))) {
            try {
                val connection = open(base + "latest.json?t=${System.currentTimeMillis() / 1000}")
                val text = connection.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
                val json = JSONObject(text)
                remember(stateFile, base)
                val entry = json.getJSONObject("files").optJSONObject("android") ?: return null
                val version = entry.optString("version").ifEmpty { json.getString("version") }
                if (BridgeProtocol.compareVersions(BridgeProtocol.parseVersion(version), BridgeProtocol.parseVersion(current)) <= 0) return null
                return Release(version, json.optString("notes"), entry.getString("name"), entry.getString("sha256"),
                    entry.optLong("size"), base)
            } catch (e: Exception) {
                errors += "${URL(base).host}: ${e.message}"
            }
        }
        throw BridgeException("GitHub is not reachable (${errors.joinToString("; ")})")
    }

    /** A small text file from downloads/ through the mirrors (last-good first); at most [maxBytes]. */
    fun fetchText(name: String, maxBytes: Int, stateFile: File? = null, mirrors: List<String> = MIRRORS): String {
        var last: Exception? = null
        for (base in ordered(mirrors, lastMirror(stateFile))) {
            try {
                val connection = open(base + name + "?t=${System.currentTimeMillis() / 1000}")
                if (connection.responseCode != 200) throw BridgeException("HTTP ${connection.responseCode}")
                val bytes = connection.inputStream.use { input ->
                    val out = java.io.ByteArrayOutputStream()
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        out.write(buffer, 0, n)
                        if (out.size() > maxBytes) throw BridgeException("$name is too large")
                    }
                    out.toByteArray()
                }
                remember(stateFile, base)
                return bytes.toString(Charsets.UTF_8)
            } catch (e: Exception) {
                last = e
            }
        }
        throw BridgeException("no mirror answered: ${last?.message}")
    }

    /** Downloads the APK (trying every mirror, continuing a partial download) and checks its SHA-256. */
    fun download(release: Release, dir: File, progress: (Long, Long) -> Unit, stateFile: File? = null,
                 mirrors: List<String> = MIRRORS, window: Long = STALL_WINDOW_MS, minRate: Long = STALL_RATE): File {
        dir.mkdirs()
        val target = File(dir, "tapikvpn-update.apk")
        val partial = File(dir, "tapikvpn-update.apk.part")
        partial.delete()                       // never continue a file from an earlier, unrelated run
        var last: Exception? = null
        val bases = listOf(release.base) + ordered(mirrors, lastMirror(stateFile)).filter { it != release.base }
        for (round in 0 until 2) {             // a second round lets a mirror that reset once continue the file
            for (base in bases) {
                try {
                    val digest = MessageDigest.getInstance("SHA-256")
                    var have = 0L
                    if (partial.exists()) partial.inputStream().use { input ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) { val n = input.read(buffer); if (n < 0) break; digest.update(buffer, 0, n); have += n }
                    }
                    val connection = open(base + release.name)
                    if (have > 0) connection.setRequestProperty("Range", "bytes=$have-")
                    val code = connection.responseCode
                    if (code != 200 && code != 206) throw BridgeException("HTTP $code")
                    val append = have > 0 && code == 206
                    if (!append) { digest.reset(); have = 0 }
                    val length = connection.contentLengthLong
                    val total = if (length > 0) have + length else release.size
                    connection.inputStream.use { input ->
                        java.io.FileOutputStream(partial, append).use { out ->
                            copyWatched(input, out, digest, have, total, progress, window, minRate)
                        }
                    }
                    val actual = digest.digest().joinToString("") { "%02x".format(it) }
                    if (actual != release.sha256.lowercase()) {
                        partial.delete()
                        throw BridgeException("SHA-256 does not match (download damaged or changed)")
                    }
                    target.delete()
                    if (!partial.renameTo(target)) throw BridgeException("cannot save the update")
                    remember(stateFile, base)
                    return target
                } catch (e: Exception) {
                    last = e
                }
            }
            if (!partial.exists()) break
        }
        partial.delete()
        throw BridgeException("download failed: ${last?.message}")
    }
}
