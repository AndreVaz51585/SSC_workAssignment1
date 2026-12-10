/* Composition only: one PROXY identity, browser session store and existing authentication client. */
package ssc.auth.browser

import ssc.auth.api.cli.ConsoleSecrets
import ssc.auth.authentication.ProxyAuthentication
import ssc.auth.authentication.ProxyLoginServer
import ssc.auth.identity.IdentityStore
import ssc.protocol.handshake.wa2.ProxyStreamHandshake
import ssc.streaming.AuthenticatedStreamRelay
import ssc.streaming.StreamingRuntime
import java.net.URI
import java.nio.file.Path
import java.util.concurrent.CountDownLatch

object AuthenticatedProxyApplication {
    fun run(args: Array<String>) {
        require(args.size in 2..6) { "Uso: auth-web-proxy <pkiDir> <https-as-url> [httpPort=8080] [localAuthPort=8787] [streamHost=127.0.0.1] [streamPort=8082]" }
        val pki = Path.of(args[0])
        val root = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
        val password = ConsoleSecrets.read("Password do keystore PROXY", "SSC_PROXY_KEYSTORE_PASSWORD_FILE")
        val proxy = try { IdentityStore.load(pki.resolve("identities/proxy.p12"), password) }
        finally { password.fill('\u0000') }
        val httpPort = (args.getOrNull(2) ?: "8080").toInt().also { require(it in 1..65535) }
        val authPort = (args.getOrNull(3) ?: "8787").toInt().also { require(it in 1..65535 && it != httpPort) }
        val originHost = args.getOrNull(4) ?: "127.0.0.1"
        val originPort = (args.getOrNull(5) ?: "8082").toInt()
        val streamPolicy = StreamingRuntime.policy()
        val streamHandshake = ProxyStreamHandshake(System.getenv("SSC_PROXY_ID") ?: "proxy-01",
            System.getenv("SSC_STREAM_ID") ?: "stream-01", proxy, root, StreamingRuntime.tokens(pki, root), streamPolicy,
            event = { println("[PROXY] $it") })
        val relay = AuthenticatedStreamRelay(originHost, originPort, streamHandshake, event = { println("[PROXY] $it") })
        val sessions = BrowserSessionStore()
        ProxyAuthentication(URI(args[1]), proxy, root).use { client ->
            BrowserProxyServer(httpPort, sessions, relay, publicPort = System.getenv("SSC_BROWSER_PUBLIC_PORT")?.toInt()) { println("[BROWSER] $it") }.use { browser ->
                ProxyLoginServer(authPort, client, proxy, root, System.getenv("SSC_PROXY_ID") ?: "proxy-01",
                    System.getenv("SSC_AS_ID") ?: "auth-01", System.getenv("SSC_STREAM_ID") ?: "stream-01", sessions,
                    event = { println("[PROXY] $it") }).use { login ->
                    Runtime.getRuntime().addShutdownHook(Thread { browser.close(); login.close() })
                    browser.start()
                    login.start()
                    println("[PROXY] Browser: http://127.0.0.1:${browser.publicPort}/; local client: 127.0.0.1:${login.port}")
                    println("[PROXY] Authenticated WA2 streaming origin: $originHost:$originPort; suites=$streamPolicy")
                    CountDownLatch(1).await()
                }
            }
        }
    }
}
