package com.tapik.vpn

import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/** New releases published in the GitHub repository (downloads/latest.json), through several mirrors. */
object GitHubUpdate {
    private const val REPO = "hackahealth/TapikVPN"
    private const val BRANCH = "main"
    private val MIRRORS = listOf(
        "https://raw.githubusercontent.com/$REPO/$BRANCH/downloads/",
        "https://github.com/$REPO/raw/$BRANCH/downloads/",
        "https://cdn.jsdelivr.net/gh/$REPO@$BRANCH/downloads/",
    )

    class Release(val version: String, val notes: String, val name: String, val sha256: String, val size: Long, val base: String)

    private fun open(url: String, timeout: Int = 15_000): HttpURLConnection =
        (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = timeout
            readTimeout = timeout
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "TapikVPN-updater")
            setRequestProperty("Cache-Control", "no-cache")
        }

    /** The newest Android release when it is newer than [current]; null when up to date. Throws when unreachable. */
    fun check(current: String): Release? {
        val errors = ArrayList<String>()
        for (base in MIRRORS) {
            try {
                val connection = open(base + "latest.json")
                val text = connection.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
                val json = JSONObject(text)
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

    /** Downloads the APK (trying every mirror) and checks its SHA-256. */
    fun download(release: Release, dir: File, progress: (Long, Long) -> Unit): File {
        dir.mkdirs()
        val target = File(dir, "tapikvpn-update.apk")
        val partial = File(dir, "tapikvpn-update.apk.part")
        var last: Exception? = null
        for (base in listOf(release.base) + MIRRORS.filter { it != release.base }) {
            try {
                val connection = open(base + release.name, 30_000)
                val total = connection.contentLengthLong.takeIf { it > 0 } ?: release.size
                val digest = MessageDigest.getInstance("SHA-256")
                var done = 0L
                connection.inputStream.use { input ->
                    partial.outputStream().use { out ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            val n = input.read(buffer)
                            if (n < 0) break
                            out.write(buffer, 0, n)
                            digest.update(buffer, 0, n)
                            done += n
                            progress(done, total)
                        }
                    }
                }
                val actual = digest.digest().joinToString("") { "%02x".format(it) }
                if (actual != release.sha256.lowercase()) throw BridgeException("SHA-256 does not match (download damaged or changed)")
                if (!partial.renameTo(target)) throw BridgeException("cannot save the update")
                return target
            } catch (e: Exception) {
                last = e
                partial.delete()
            }
        }
        throw BridgeException("download failed: ${last?.message}")
    }
}
