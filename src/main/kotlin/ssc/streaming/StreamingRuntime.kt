/* Startup/provisioning only. Stream service reads its own private keystore and public AS trust material. */
package ssc.streaming

import ssc.auth.api.cli.ConsoleSecrets
import ssc.auth.identity.*
import ssc.auth.token.AuthTokenService
import ssc.protocol.handshake.wa2.*
import java.net.InetSocketAddress
import java.nio.file.Path
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch

object StreamingRuntime {
    fun server(args: Array<String>) {
        require(args.size in 2..4) { "Uso: auth-stream-server <pkiDir> <mediaDir> [port=8082] [bind=127.0.0.1]" }
        val pki = Path.of(args[0])
        val root = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
        val password = ConsoleSecrets.read("Password do keystore STREAM_SERVER", "SSC_STREAM_KEYSTORE_PASSWORD_FILE")
        val identity = try { IdentityStore.load(pki.resolve("identities/stream_server.p12"), password) }
        finally { password.fill('\u0000') }
        val port = (args.getOrNull(2) ?: "8082").toInt().also { require(it in 1..65535) }
        val bind = args.getOrNull(3) ?: "127.0.0.1"
        val serverId = System.getenv("SSC_STREAM_ID") ?: "stream-01"
        val handshake = ServerStreamHandshake(serverId, identity, root, tokens(pki, root), StreamReplayCache(), policy(),
            event = { println("[STREAM] $it") })
        AuthenticatedStreamServer(InetSocketAddress(bind, port), Path.of(args[1]), handshake) { println("[STREAM] $it") }.use { server ->
            Runtime.getRuntime().addShutdownHook(Thread { server.close() })
            server.start()
            println("[STREAM] WA2 TCP on $bind:${server.port}; no PSK; AS tokens validated offline")
            CountDownLatch(1).await()
        }
    }

    fun tokens(pki: Path, root: X509Certificate): AuthTokenService {
        val chain = listOf(IdentityStore.readCertificate(pki.resolve("public/auth_server.pem")),
            IdentityStore.readCertificate(pki.resolve("trust/issuer.pem")), root)
        return AuthTokenService(System.getenv("SSC_AS_ID") ?: "auth-01", chain, root)
    }

    fun policy(): List<StreamSuite> {
        val configured = System.getenv("SSC_STREAM_SUITES")
        val suites = configured?.split(',')?.map { StreamSuite.valueOf(it.trim()) } ?: StreamSuite.defaultPolicy
        StreamSuite.validatePolicy(suites)
        return suites.toList()
    }
}
