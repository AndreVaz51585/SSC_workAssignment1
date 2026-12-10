/* Composição do AS: identidade/TLS → database → repository → service → handlers HTTPS. */
package ssc.auth.api

import ssc.auth.api.cli.ConsoleSecrets
import ssc.auth.api.database.AuthDatabase
import ssc.auth.api.http.AuthHttpServer
import ssc.auth.identity.IdentityStore
import ssc.auth.api.repository.UserRepository
import ssc.auth.api.service.UserService
import java.net.InetSocketAddress
import java.nio.file.Path
import java.util.concurrent.CountDownLatch

object AuthApplication {
    fun run(args: Array<String>) {
        require(args.size in 1..4) { "Uso: auth-server <pkiDir> [dbPath] [port=8443] [bind=127.0.0.1]" }
        val pki = Path.of(args[0])
        val root = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
        val password = ConsoleSecrets.read("Password dos keystores AS", "SSC_AS_KEYSTORE_PASSWORD_FILE")
        val signing: ssc.auth.identity.StoredIdentity
        val encryption: ssc.auth.identity.StoredIdentity
        try {
            signing = IdentityStore.load(pki.resolve("identities/auth_server.p12"), password)
            encryption = IdentityStore.load(pki.resolve("identities/auth_encryption.p12"), password)
        } finally { password.fill('\u0000') }
        val asId = System.getenv("SSC_AS_ID") ?: "auth-01"
        val administrators = setOf(System.getenv("SSC_ADMIN_ID") ?: "admin-01")
        val database = AuthDatabase(Path.of(args.getOrNull(1) ?: pki.resolve("as/auth.db").toString()))
        val repository = UserRepository(database)
        val service = UserService(repository, root, administrators)
        val port = (args.getOrNull(2) ?: "8443").toInt().also { require(it in 1..65535) }
        val bind = args.getOrNull(3) ?: "127.0.0.1"
        val server = AuthHttpServer(InetSocketAddress(bind, port), service, signing, encryption, root, asId, administrators)
        val authentication = ssc.auth.api.authentication.AuthenticationService(
            ssc.auth.api.authentication.AuthenticationRepository(database, repository), signing, encryption, root,
            asId, setOf(System.getenv("SSC_STREAM_ID") ?: "stream-01"), event = { println("[AS] $it") },
        )
        server.registerAuthentication(ssc.auth.api.authentication.AuthenticationHandler(authentication))
        server.start()
        Runtime.getRuntime().addShutdownHook(Thread { server.close() })
        println("AS management on https://$bind:${server.port}/management/users (TLS 1.3, ADMIN required)")
        println("AS authentication on https://$bind:${server.port}/auth (TLS 1.3, PROXY required)")
        CountDownLatch(1).await()
    }
}
