package com.tapik.vpn

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Random

/** Update downloads on filtered networks: reset and stalled mirrors, resume, last-good mirror (local servers). */
class GitHubUpdateTest {
    private val body = ByteArray(300 * 1024).also { Random(7).nextBytes(it) }
    private val sha = MessageDigest.getInstance("SHA-256").digest(body).joinToString("") { "%02x".format(it) }
    private val servers = ArrayList<ServerSocket>()
    private val ranges = HashMap<String, MutableList<String?>>()

    /** A tiny HTTP/1.0 mirror on a plain socket (the JDK HTTP server is not on Android's test classpath). */
    private fun mirror(mode: String): String {
        val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val hits = ArrayList<String?>()
        thread(isDaemon = true) {
            while (!server.isClosed) {
                val socket = try { server.accept() } catch (e: Exception) { break }
                thread(isDaemon = true) { serve(socket, mode, hits) }
            }
        }
        servers += server
        val url = "http://127.0.0.1:${server.localPort}/d/"
        ranges[url] = hits
        return url
    }

    private fun serve(socket: Socket, mode: String, hits: MutableList<String?>) {
        socket.use {
            try {
                val reader = it.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                var range: String? = null
                while (true) {
                    val line = reader.readLine() ?: return
                    if (line.isEmpty()) break
                    if (line.lowercase().startsWith("range:")) range = line.substringAfter(':').trim()
                }
                synchronized(hits) { hits += range }
                val start = if (range != null) range.substringAfter("=").substringBefore("-").toInt() else 0
                val data = body.copyOfRange(start, body.size)
                val out = it.getOutputStream()
                val status = if (start > 0) "206 Partial Content" else "200 OK"
                out.write("HTTP/1.0 $status\r\nContent-Length: ${data.size}\r\n\r\n".toByteArray())
                when (mode) {
                    "reset" -> { out.write(data, 0, 100 * 1024); out.flush(); it.setSoLinger(true, 0) }
                    "slow" -> {
                        out.write(data, 0, 64 * 1024); out.flush()
                        var i = 64 * 1024
                        while (i < data.size) { out.write(data, i, minOf(512, data.size - i)); out.flush(); i += 512; Thread.sleep(50) }
                    }
                    else -> out.write(data)
                }
                out.flush()
            } catch (e: Exception) { }
        }
    }

    @After fun stop() { servers.forEach { try { it.close() } catch (e: Exception) { } } }

    private fun release(base: String) = GitHubUpdate.Release("9.9.9", "", "tapik.apk", sha, body.size.toLong(), base)

    @Test fun resetMirrorIsContinuedOnTheNext() {
        val bad = mirror("reset")
        val good = mirror("ok")
        val dir = Files.createTempDirectory("upd").toFile()
        val state = File(dir, "state")
        val file = GitHubUpdate.download(release(bad), dir, { _, _ -> }, state, listOf(bad, good))
        assertArrayEquals(body, file.readBytes())
        val r = ranges[good]!!.first()
        assertTrue("" + ranges, r != null && r != "bytes=0-")
        assertEquals(good, state.readText())
    }

    @Test fun stalledMirrorIsLeft() {
        val slow = mirror("slow")
        val good = mirror("ok")
        val dir = Files.createTempDirectory("upd").toFile()
        val started = System.nanoTime()
        val file = GitHubUpdate.download(release(slow), dir, { _, _ -> }, null, listOf(slow, good), 500, 50 * 1024)
        assertTrue((System.nanoTime() - started) / 1_000_000 < 5000)
        assertArrayEquals(body, file.readBytes())
    }

    @Test fun badHashFails() {
        val good = mirror("ok")
        val dir = Files.createTempDirectory("upd").toFile()
        val wrong = GitHubUpdate.Release("9", "", "tapik.apk", "00", body.size.toLong(), good)
        val error = runCatching { GitHubUpdate.download(wrong, dir, { _, _ -> }, null, listOf(good)) }.exceptionOrNull()
        assertTrue(error?.message ?: "", error?.message?.contains("SHA-256") == true)
        assertTrue(!File(dir, "tapikvpn-update.apk.part").exists())
    }

    @Test fun lastGoodMirrorFirst() {
        assertEquals(listOf("c", "a", "b"), GitHubUpdate.ordered(listOf("a", "b", "c"), "c"))
        assertEquals(listOf("a", "b"), GitHubUpdate.ordered(listOf("a", "b"), "gone"))
        assertEquals(listOf("a", "b"), GitHubUpdate.ordered(listOf("a", "b"), null))
    }
}
