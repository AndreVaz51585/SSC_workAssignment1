/* HTTPS /auth adapter; all authentication decisions belong to AuthenticationService. */
package ssc.auth.api.authentication

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsExchange
import ssc.auth.authentication.AuthenticationCodec
import java.security.cert.X509Certificate

class AuthenticationHandler(private val service: AuthenticationService) {
    fun handle(exchange: HttpExchange) {
        try {
            require(exchange is HttpsExchange && exchange.sslSession.protocol == "TLSv1.3")
            require(exchange.requestMethod == "POST" && exchange.requestURI.rawPath == "/auth" && exchange.requestURI.rawQuery == null)
            require(exchange.requestHeaders.getFirst("Content-Type") == AuthenticationCodec.CONTENT_TYPE)
            val body = exchange.requestBody.readNBytes(AuthenticationCodec.MAX_MESSAGE + 1)
            require(body.size <= AuthenticationCodec.MAX_MESSAGE)
            val request = AuthenticationCodec.decodeRequest(body)
            val chain = exchange.sslSession.peerCertificates.map { it as X509Certificate }
            val response = service.authenticate(request, chain)
            val bytes = AuthenticationCodec.encodeResponse(response)
            exchange.responseHeaders.set("Content-Type", AuthenticationCodec.CONTENT_TYPE)
            exchange.responseHeaders.set("Cache-Control", "no-store")
            exchange.sendResponseHeaders(200, bytes.size.toLong())
            exchange.responseBody.use { it.write(bytes) }
        } catch (_: Exception) {
            try { exchange.sendResponseHeaders(400, -1) } catch (_: Exception) { }
        } finally {
            exchange.close()
        }
    }
}
