/* Bridge authenticated WA2 records to HTTP. Reuses WA1 range/receiver/metrics; no buffering of whole videos. */
package ssc.streaming

import com.sun.net.httpserver.HttpExchange
import ssc.auth.browser.BrowserSession
import ssc.metrics.StreamMetrics
import ssc.metrics.StreamMetricsSnapshot
import ssc.protocol.dto.MediaResponseMetadata
import ssc.protocol.handshake.wa2.ProxyStreamHandshake
import ssc.protocol.handshake.wa2.StreamSuite
import ssc.protocol.stream.SecureStreamReceiver
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.UUID

class AuthenticatedStreamRelay(
    private val host: String, private val port: Int, private val handshake: ProxyStreamHandshake,
    private val metrics: (String, StreamMetricsSnapshot) -> Unit = { _, _ -> },
    private val event: (String) -> Unit = {},
) {
    init { require(port in 1..65535) }

    fun serve(exchange: HttpExchange, browser: BrowserSession, media: String, range: String?) {
        val response = BrowserResponse(exchange)
        val measurement = StreamMetrics()
        var suite: StreamSuite? = null
        try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), 15000)
                socket.soTimeout = 15000
                val negotiated = handshake.perform(socket.getInputStream(), socket.getOutputStream(), browser.token, media, range)
                require(negotiated.userId == browser.verified.userId)
                suite = negotiated.suite
                SecureStreamReceiver(negotiated.session, negotiated.suite.settings(), measurement)
                    .receive(socket.getInputStream(), response, response::metadata)
            }
        } catch (_: Exception) {
            // A cancelled seek may be routine. Never append a second HTTP status after headers/body.
            event("STREAM_RESPONSE_ABORTED; handshake rejected, transfer failed or browser cancelled")
            if (!response.started) response.unavailable()
        } finally {
            measurement.result?.let { snapshot ->
                val selected = requireNotNull(suite)
                if (System.getenv("METRICS_FORMAT").equals("detailed", ignoreCase = true)) {
                    event(snapshot.toLogLine(UUID.randomUUID().toString(), media, selected.name, selected.keyBytes * 8, null))
                } else {
                    event(snapshot.toSummary(media))
                }
                metrics(media, snapshot)
            }
        }
    }

    private class BrowserResponse(private val exchange: HttpExchange) : OutputStream() {
        var started = false
            private set
        private var body: OutputStream? = null

        fun metadata(value: MediaResponseMetadata) {
            value.validate()
            val headers = exchange.responseHeaders
            headers.set("Cache-Control", "no-store")
            headers.set("X-Content-Type-Options", "nosniff")
            value.contentType?.let { headers.set("Content-Type", it) }
            if (value.acceptRanges) headers.set("Accept-Ranges", "bytes")
            if (value.statusCode == 206)
                headers.set("Content-Range", "bytes ${value.rangeStart}-${value.rangeEndInclusive}/${value.totalLength}")
            if (value.statusCode == 416) headers.set("Content-Range", "bytes */${value.totalLength}")
            if (value.contentLength == 0L) headers.set("Content-Length", "0")
            started = true
            exchange.sendResponseHeaders(value.statusCode, if (value.contentLength == 0L) -1 else value.contentLength)
            body = if (value.contentLength == 0L) OutputStream.nullOutputStream() else exchange.responseBody
        }

        fun unavailable() {
            val bytes = "Streaming indisponível: ligação segura não estabelecida.".toByteArray(Charsets.UTF_8)
            started = true
            exchange.responseHeaders.set("Cache-Control", "no-store")
            exchange.responseHeaders.set("Content-Type", "text/plain; charset=utf-8")
            exchange.sendResponseHeaders(502, bytes.size.toLong())
            exchange.responseBody.write(bytes)
        }

        override fun write(value: Int) { requireNotNull(body).write(value) }
        override fun write(bytes: ByteArray, offset: Int, length: Int) { requireNotNull(body).write(bytes, offset, length) }
        override fun flush() { body?.flush() }
    }
}
