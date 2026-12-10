/* Local HTTP session boundary. Media never falls back to the unauthenticated/WA1 origin protocol. */
package ssc.auth.browser

import ssc.streaming.AuthenticatedStreamRelay
import ssc.HttpUtil
import ssc.media.SecureMediaSource
import ssc.protocol.handshake.HandshakeWire
import com.nimbusds.jose.util.JSONObjectUtils
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.nio.charset.StandardCharsets.UTF_8
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

class BrowserProxyServer(
    port: Int, private val sessions: BrowserSessionStore, private val relay: AuthenticatedStreamRelay? = null,
    publicPort: Int? = null,
    private val event: (String) -> Unit = {},
) : AutoCloseable {
    private val workers = ThreadPoolExecutor(4, 4, 0, TimeUnit.MILLISECONDS, ArrayBlockingQueue(16))
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", port), 16)
    val port: Int get() = server.address.port
    val publicPort: Int = publicPort?.also { require(it in 1..65535) } ?: server.address.port
    private val origin: String get() = "http://127.0.0.1:$publicPort"

    init {
        if (System.getProperty("sun.net.httpserver.maxReqTime") == null) System.setProperty("sun.net.httpserver.maxReqTime", "15")
        if (System.getProperty("sun.net.httpserver.maxRspTime") == null) System.setProperty("sun.net.httpserver.maxRspTime", "15")
        server.executor = workers
        server.createContext("/", ::handle)
    }

    fun start(): BrowserProxyServer { server.start(); return this }
    override fun close() { server.stop(0); workers.shutdownNow() }

    private fun handle(exchange: HttpExchange) {
        try {
            validateOrigin(exchange)
            val cookie = readCookie(exchange)
            when {
                exchange.requestMethod == "GET" && exchange.requestURI.rawPath == "/" -> page(exchange, cookie)
                exchange.requestMethod == "GET" && exchange.requestURI.rawPath == "/session/status" -> status(exchange, cookie)
                exchange.requestMethod == "POST" && exchange.requestURI.rawPath == "/session/logout" -> logout(exchange, cookie)
                exchange.requestMethod == "GET" && (exchange.requestURI.rawPath == "/catalog" || exchange.requestURI.rawPath.startsWith("/video/")) -> media(exchange, cookie)
                else -> reply(exchange, 404, "Recurso inexistente.")
            }
        } catch (_: IllegalArgumentException) {
            reply(exchange, 400, "Pedido inválido.")
        } catch (_: IllegalStateException) {
            reply(exchange, 429, "Limite de sessões locais atingido.")
        } catch (_: Exception) {
            runCatching { reply(exchange, 500, "Operação indisponível.") }
        } finally { exchange.close() }
    }

    private fun validateOrigin(exchange: HttpExchange) {
        require(exchange.remoteAddress.address.isLoopbackAddress)
        require(exchange.requestHeaders["Host"] == listOf("127.0.0.1:$publicPort"))
        require(exchange.requestURI.rawQuery == null && exchange.requestURI.rawPath.length <= 512)
        val origins = exchange.requestHeaders["Origin"]
        if (origins != null) require(origins == listOf(origin))
        val site = exchange.requestHeaders.getFirst("Sec-Fetch-Site")
        require(site == null || site in setOf("same-origin", "none"))
        if (exchange.requestMethod == "POST") require(origins == listOf(origin))
    }

    private fun page(exchange: HttpExchange, cookie: String?) {
        val view = requireNotNull(sessions.view(cookie, create = true))
        setCookie(exchange, view.cookie)
        val nonce = view.csrf
        exchange.responseHeaders.set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-$nonce'; style-src 'nonce-$nonce'; connect-src 'self'; media-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        reply(exchange, 200, BrowserPage.render(view), "text/html; charset=utf-8")
    }

    private fun status(exchange: HttpExchange, cookie: String?) {
        val view = sessions.view(cookie)
        if (view == null) { reply(exchange, 401, "Sessão expirada ou inexistente."); return }
        if (view.cookie != cookie) {
            setCookie(exchange, view.cookie)
            event("BROWSER_SESSION_ACTIVATED; cookie rotated")
        }
        val json = JSONObjectUtils.toJSONString(mapOf("authenticated" to view.authenticated, "userId" to view.userId,
            "expiresAt" to view.expiresAt, "csrf" to view.csrf))
        reply(exchange, 200, json, "application/json; charset=utf-8")
    }

    private fun logout(exchange: HttpExchange, cookie: String?) {
        require(exchange.requestHeaders.getFirst("Content-Type")?.substringBefore(';') == "application/x-www-form-urlencoded")
        val body = exchange.requestBody.readNBytes(257)
        require(body.size <= 256)
        val parts = body.toString(UTF_8).split('=')
        require(parts.size == 2 && parts[0] == "csrf")
        val csrf = URLDecoder.decode(parts[1], UTF_8)
        if (cookie == null || !sessions.logout(cookie, csrf)) { reply(exchange, 403, "Sessão ou proteção CSRF inválida."); return }
        exchange.responseHeaders.add("Set-Cookie", "ssc_browser=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
        exchange.responseHeaders.set("Location", "/")
        event("BROWSER_SESSION_LOGGED_OUT")
        reply(exchange, 303, "Sessão terminada.")
    }

    private fun media(exchange: HttpExchange, cookie: String?) {
        val browser = sessions.session(cookie)
        if (browser == null) {
            event("MEDIA_DENIED; authenticated browser session required")
            reply(exchange, 401, "Autenticação necessária. Abre http://127.0.0.1:$port/.")
            return
        }
        val resource = if (exchange.requestURI.rawPath == "/catalog") SecureMediaSource.CATALOG
        else HttpUtil.decodeName(exchange.requestURI.rawPath.removePrefix("/video/")).also {
            HandshakeWire.validateMedia(it)
            require(it != SecureMediaSource.CATALOG)
        }
        val ranges = exchange.requestHeaders["Range"].orEmpty()
        require(ranges.size <= 1)
        val range = if (exchange.requestHeaders.containsKey("If-Range")) null else ranges.singleOrNull()
        HandshakeWire.validateRange(range)
        if (relay == null) {
            reply(exchange, 503, "Serviço de vídeo indisponível.")
            return
        }
        relay.serve(exchange, browser, resource, range)
    }

    private fun readCookie(exchange: HttpExchange): String? {
        val headers = exchange.requestHeaders["Cookie"].orEmpty()
        require(headers.sumOf { it.length } <= 4096)
        val values = headers.flatMap { it.split(';') }.map { it.trim().split('=', limit = 2) }
            .filter { it.size == 2 && it[0] == "ssc_browser" }
        require(values.size <= 1)
        return values.singleOrNull()?.get(1)?.also { require(it.matches(Regex("[A-Za-z0-9_-]{43}"))) }
    }

    private fun setCookie(exchange: HttpExchange, value: String) {
        exchange.responseHeaders.add("Set-Cookie", "ssc_browser=$value; Path=/; HttpOnly; SameSite=Strict")
    }

    private fun reply(exchange: HttpExchange, status: Int, body: String, contentType: String = "text/plain; charset=utf-8") {
        val bytes = body.toByteArray(UTF_8)
        exchange.responseHeaders.set("Content-Type", contentType)
        exchange.responseHeaders.set("Cache-Control", "no-store")
        exchange.responseHeaders.set("X-Content-Type-Options", "nosniff")
        exchange.responseHeaders.set("Referrer-Policy", "same-origin")
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.use { it.write(bytes) }
    }
}
