package ssc.evaluation

import ssc.auth.identity.IdentityStore
import ssc.auth.setup.SetupCommand
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom
import java.util.Base64

/** Disposable evaluation identities; credentials stay under ignored runtime/, never in evidence files. */
object PrepareEvaluation {
    @JvmStatic fun main(args: Array<String>) {
        val directory = Path.of(args.firstOrNull() ?: "runtime/evaluation")
        Files.createDirectories(directory)
        if (Files.getFileStore(directory).supportsFileAttributeView("posix"))
            Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
        val pki = directory.resolve("pki")
        if (Files.exists(pki)) {
            require(Files.isRegularFile(directory.resolve("keystore.secret")))
            println("Evaluation PKI already exists; preserving keys and secrets")
            return
        }
        val password = secret()
        try {
            SetupCommand.create(pki, password)
            write(directory.resolve("keystore.secret"), password)
            val account = if (args.getOrNull(1) == "--demo") "ssc-demo-password".toCharArray() else secret()
            try { write(directory.resolve("account.secret"), account) } finally { account.fill('\u0000') }
        } finally { password.fill('\u0000') }
        println("Prepared evaluation PKI/secrets under $directory (ignored); no credentials printed")
    }

    private fun secret() = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(ByteArray(32).also(SecureRandom()::nextBytes)).toCharArray()

    private fun write(path: Path, chars: CharArray) {
        val attributes = if (Files.getFileStore(path.parent).supportsFileAttributeView("posix"))
            arrayOf(PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))) else emptyArray()
        Files.createFile(path, *attributes)
        Files.writeString(path, String(chars))
    }
}
