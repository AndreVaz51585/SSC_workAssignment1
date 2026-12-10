/* CLI administrativa: usa HTTPS e identidade ADMIN; nunca abre diretamente a base SQLite. */
package ssc.auth.api.cli

import ssc.auth.api.domain.*
import ssc.auth.api.http.AdminClient
import ssc.auth.identity.IdentityStore
import ssc.auth.password.PasswordProof
import java.net.URI
import java.nio.file.Path

object AdminCommand {
    fun run(args: Array<String>) {
        require(args.size >= 3) { "Uso: admin <pkiDir> <https-url> <list|get|create|update|delete|unblock> [argumentos]" }
        val pki = Path.of(args[0]); val url = URI(args[1]); val operation = args[2]
        val password = ConsoleSecrets.read("Password do keystore ADMIN", "SSC_ADMIN_KEYSTORE_PASSWORD_FILE")
        val identity = try { IdentityStore.load(pki.resolve("identities/admin.p12"), password) }
        finally { password.fill('\u0000') }
        val root = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
        val encryption = listOf(IdentityStore.readCertificate(pki.resolve("public/auth_encryption.pem")),
            IdentityStore.readCertificate(pki.resolve("trust/issuer.pem")), root)
        val client = AdminClient(url, System.getenv("SSC_ADMIN_ID") ?: "admin-01", System.getenv("SSC_AS_ID") ?: "auth-01",
            identity, root, encryption)
        val result = when (operation) {
            "list" -> { require(args.size == 3); client.execute(UserOperation.LIST) }
            "get" -> { require(args.size == 4); client.execute(UserOperation.GET, args[3]) }
            "delete", "unblock" -> {
                require(args.size == 4)
                val revision = client.execute(UserOperation.GET, args[3]).revision
                client.execute(if (operation == "delete") UserOperation.DELETE else UserOperation.UNBLOCK, args[3], expectedRevision = revision)
            }
            "create", "update" -> {
                require(args.size in 5..8) {
                    "Uso: admin <pkiDir> <url> $operation <userId> <username> [course=SSC] [ACTIVE|BLOCKED] [userCertificateFile]"
                }
                val id = args[3]
                val userCertificate = IdentityStore.readCertificate(args.getOrNull(7)?.let(Path::of) ?: pki.resolve("public/user.pem"))
                val userChain = listOf(userCertificate.encoded, encryption[1].encoded, root.encoded)
                val accountPassword = if (operation == "create") ConsoleSecrets.read("Password inicial do utilizador") else null
                val proof = accountPassword?.let { try { PasswordProof.derive(id, it) } finally { it.fill('\u0000') } }
                val input = UserInput(id, listOf(args[4]), mapOf("course" to (args.getOrNull(5) ?: "SSC")),
                    AccountStatus.valueOf(args.getOrNull(6) ?: "ACTIVE"), certificateChain = userChain, passwordProof = proof)
                try {
                    val revision = client.execute(UserOperation.LIST).revision
                    client.execute(if (operation == "create") UserOperation.CREATE else UserOperation.UPDATE,
                        id, input, revision)
                } finally { input.clearProof() }
            }
            else -> error("Operação administrativa desconhecida")
        }
        println("Revision: ${result.revision}")
        result.users.forEach { user ->
            println("${user.userId}: ${user.status}; failed=${user.failedAttempts}/${user.failedAttemptLimit}")
            if (user.secondaryIds.isNotEmpty()) println("  identifiers=${user.secondaryIds}; attributes=${user.attributes}")
        }
    }
}
