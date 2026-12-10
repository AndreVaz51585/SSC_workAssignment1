/* Loopback USER-client listener; shared by terminal-only and browser-associated proxy modes. */
package ssc.auth.authentication

import ssc.auth.browser.BrowserSession
import ssc.auth.browser.BrowserSessionStore
import ssc.auth.flow.LocalCredentialPreparation
import ssc.auth.identity.*
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.cert.X509Certificate
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

class ProxyLoginServer(
    port: Int, private val client: ProxyAuthentication, private val proxy: StoredIdentity,
    private val root: X509Certificate, private val proxyId: String, private val asId: String,
    private val audience: String, private val browserSessions: BrowserSessionStore? = null,
    private val acceptedToken: (String) -> Unit = {}, private val event: (String) -> Unit = {},
) : AutoCloseable {
    private val listener = ServerSocket().apply { bind(InetSocketAddress("127.0.0.1", port), 8) }
    val port: Int get() = listener.localPort
    private val sockets = ConcurrentHashMap.newKeySet<Socket>()
    private val workers = ThreadPoolExecutor(2, 2, 0, TimeUnit.MILLISECONDS, ArrayBlockingQueue(4))
    private val thread = Thread({ acceptConnections() }, "wa2-local-auth").apply { isDaemon = true }

    fun start(): ProxyLoginServer { thread.start(); return this }

    private fun acceptConnections() {
        while (!listener.isClosed) {
            val socket = try { listener.accept() } catch (_: Exception) { break }
            sockets.add(socket)
            try {
                workers.execute {
                    socket.use {
                        socket.soTimeout = 120_000
                        try { authenticateLocal(socket) }
                        catch (_: Exception) { event("AUTHENTICATION_ABORTED; no session granted") }
                        finally { sockets.remove(socket) }
                    }
                }
            } catch (_: java.util.concurrent.RejectedExecutionException) {
                sockets.remove(socket); socket.close()
            }
        }
    }

    private fun authenticateLocal(socket: Socket) {
        val input = DataInputStream(socket.getInputStream())
        val output = DataOutputStream(socket.getOutputStream())
        val challenge = AuthenticationCodec.readFrame(input).also { require(it.size == 32) }
        val offer = LocalCredentialPreparation.createOffer(proxyId, asId, audience, proxy, root, challenge)
        AuthenticationCodec.writeFrame(output, AuthenticationCodec.encodeOffer(offer))
        event("SIGNED_OFFER_SENT; client challenge + fresh proxy nonce")
        val pairing = browserSessions?.let { store ->
            AuthenticationCodec.readFrame(input).also { require(it.size == 43) }.toString(Charsets.US_ASCII)
                .also(store::requirePairing)
        }
        val credential = AuthenticationCodec.decodeCredential(AuthenticationCodec.readFrame(input))
        val request = client.prepare(credential, offer)
        event("M1_SIGNED_AND_SENT; encrypted user credential remains opaque")
        val response = client.send(request)
        val verified = client.validateResponse(request, response, offer.audience)
        event("AS_CERTIFICATE_RESPONSE_SIGNATURE_AND_REQUEST_BINDING_OK")
        if (verified == null) {
            event("AUTH_DENIED; no token/session granted")
        } else {
            if (pairing != null) {
                requireNotNull(browserSessions).completePairing(pairing, BrowserSession(response.token, verified))
                event("BROWSER_PAIRING_ACCEPTED; one-use code consumed")
            }
            acceptedToken(response.token)
            event("JWT_SIGNATURE_CLAIMS_AND_PROXY_BINDING_OK")
            event("AUTH_ACCEPTED user=${verified.userId} audience=${verified.audience} expires=${verified.expiresAt}")
        }
        AuthenticationCodec.writeFrame(output, AuthenticationCodec.encodeRequest(request))
        AuthenticationCodec.writeFrame(output, AuthenticationCodec.encodeResponse(response))
    }

    override fun close() {
        listener.close()
        sockets.forEach { it.close() }
        workers.shutdownNow()
    }
}
