package ssc.auth.setup

import ssc.auth.api.cli.ConsoleSecrets
import ssc.auth.api.domain.*
import ssc.auth.api.http.AdminClient
import ssc.auth.identity.IdentityStore
import ssc.auth.password.PasswordProof
import java.net.URI
import java.nio.file.Path

/** Local demo bootstrap through the normal authenticated API; preserves existing accounts. */
object DemoEnrollment {
    fun run(args: Array<String>) {
        require(args.size == 2) { "Uso: demo-enroll <pkiDir> <https-as-url>" }
        val pki = Path.of(args[0])
        val secret = ConsoleSecrets.read("Password ADMIN", "SSC_ADMIN_KEYSTORE_PASSWORD_FILE")
        val admin = try { IdentityStore.load(pki.resolve("identities/admin.p12"), secret) }
        finally { secret.fill('\u0000') }
        val root = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
        val issuer = IdentityStore.readCertificate(pki.resolve("trust/issuer.pem"))
        val encryption = IdentityStore.readCertificate(pki.resolve("public/auth_encryption.pem"))
        val client = AdminClient(URI(args[1]), "admin-01", "auth-01", admin, root, listOf(encryption, issuer, root))
        try {
            awaitServer(client)
            if (exists(client)) {
                println("[DEMO] Existing Alice preserved; no password/status reset")
                return
            }
            val password = ConsoleSecrets.read("Password da conta demo", "SSC_USER_PASSWORD_FILE")
            val proof = try { PasswordProof.derive("alice@example.test", password) } finally { password.fill('\u0000') }
            val input = UserInput("alice@example.test", listOf("alice"), mapOf("course" to "SSC"),
                failedAttemptLimit = 3, certificateChain = listOf(IdentityStore.readCertificate(pki.resolve("public/user.pem")).encoded,
                    issuer.encoded, root.encoded), passwordProof = proof)
            try {
                val revision = client.execute(UserOperation.LIST).revision
                client.execute(UserOperation.CREATE, input.userId, input, revision)
                println("[DEMO] Alice registered through ADMIN mTLS/signed API; ready for login")
            } finally { input.clearProof() }
        } finally { client.transport.close() }
    }

    private fun exists(client: AdminClient): Boolean = try {
        client.execute(UserOperation.GET, "alice@example.test")
        true
    } catch (failure: OperationFailure) {
        if (failure.status != 404) throw failure
        false
    }

    private fun awaitServer(client: AdminClient) {
        repeat(30) { attempt ->
            try { client.execute(UserOperation.LIST); return }
            catch (failure: java.io.IOException) {
                if (attempt == 29) throw failure
                Thread.sleep(1000)
            }
        }
    }
}
