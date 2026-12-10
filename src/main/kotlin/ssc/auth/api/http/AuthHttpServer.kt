/* Shared HTTPS listener for ADMIN management and PROXY authentication; no account/protocol logic here. */
package ssc.auth.api.http

import com.sun.net.httpserver.*
import ssc.auth.api.authentication.AuthenticationHandler
import ssc.auth.api.service.UserService
import ssc.auth.api.transport.TlsContexts
import ssc.auth.identity.*
import java.net.InetSocketAddress
import java.security.cert.X509Certificate
import java.time.Clock
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

class AuthHttpServer(
    address: InetSocketAddress, service: UserService,
    signingIdentity: StoredIdentity, encryptionIdentity: StoredIdentity,
    root: X509Certificate, asId: String, administrators: Set<String>,
    clock: Clock = Clock.systemUTC(),
) : AutoCloseable {
    private val executor = ThreadPoolExecutor(4, 4, 0, TimeUnit.MILLISECONDS, ArrayBlockingQueue(16))
    private val server: HttpsServer
    val port: Int get() = server.address.port

    init {
        CertificateValidation.validate(signingIdentity.chain, root, PeerIdentity(IdentityRole.AUTH_SERVER, asId), clock.instant())
        CertificateValidation.validate(encryptionIdentity.chain, root, PeerIdentity(IdentityRole.AUTH_ENCRYPTION, asId), clock.instant())
        if (System.getProperty("sun.net.httpserver.maxReqTime") == null) System.setProperty("sun.net.httpserver.maxReqTime", "15")
        if (System.getProperty("sun.net.httpserver.maxRspTime") == null) System.setProperty("sun.net.httpserver.maxRspTime", "15")
        server = HttpsServer.create(address, 32)
        val context = TlsContexts.create(signingIdentity, root)
        server.httpsConfigurator = object : HttpsConfigurator(context) {
            override fun configure(parameters: HttpsParameters) {
                parameters.setSSLParameters(TlsContexts.parameters(client = false))
            }
        }
        server.executor = executor
        val management = ManagementHandlers(service, signingIdentity, encryptionIdentity, root, asId, administrators, clock)
        server.createContext("/management/users", management::handle)
    }

    fun registerAuthentication(handler: AuthenticationHandler) { server.createContext("/auth", handler::handle) }
    fun start(): AuthHttpServer { server.start(); return this }
    override fun close() { server.stop(0); executor.shutdownNow() }
}
