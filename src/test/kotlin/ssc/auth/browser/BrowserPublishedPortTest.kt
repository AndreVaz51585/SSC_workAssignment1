package ssc.auth.browser

import java.net.Socket
import kotlin.test.Test
import kotlin.test.assertEquals

class BrowserPublishedPortTest {
    @Test
    fun `forwarded port preserves Host Origin and logout protections`() {
        BrowserProxyServer(0, BrowserSessionStore(), publicPort = 18080).use { server ->
            server.start()
            fun status(host: String, origin: String? = null, method: String = "GET"): Int =
                Socket("127.0.0.1", server.port).use { socket ->
                    socket.soTimeout = 5000
                    val path = if (method == "POST") "/session/logout" else "/"
                    val headers = "$method $path HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n" +
                        (origin?.let { "Origin: $it\r\n" } ?: "") +
                        if (method == "POST") "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 10\r\n\r\ncsrf=wrong" else "\r\n"
                    socket.getOutputStream().write(headers.toByteArray())
                    socket.getInputStream().bufferedReader().readLine().split(' ')[1].toInt()
                }
            assertEquals(200, status("127.0.0.1:18080"))
            assertEquals(400, status("127.0.0.1:${server.port}"))
            assertEquals(400, status("attacker.test:18080"))
            assertEquals(400, status("127.0.0.1:18080", "http://attacker.test"))
            assertEquals(400, status("127.0.0.1:18080", method = "POST"))
            assertEquals(403, status("127.0.0.1:18080", "http://127.0.0.1:18080", "POST"))
        }
    }
}
