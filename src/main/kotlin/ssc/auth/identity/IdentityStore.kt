/*
 * Responsabilidade: Guarda e carrega privadas/cadeias em PKCS#12 e certificados públicos PEM.
 * Ligação: Devolve StoredIdentity. Não valida confiança na cadeia; CertificateValidation faz essa parte.
 */
package ssc.auth.identity

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

class StoredIdentity(val privateKey: PrivateKey, chain: List<X509Certificate>) {
    val chain: List<X509Certificate> = chain.toList()
    val certificate: X509Certificate get() = chain.first()
    init { require(chain.size in 1..3) }
    override fun toString() = "StoredIdentity(privateKey=REDACTED)"
}

/** PKCS#12 persistence, not certificate trust validation. Password arrays belong to the caller. */
object IdentityStore {
    private const val ALIAS = "identity"

    fun save(path: Path, password: CharArray, identity: StoredIdentity) {
        require(password.size >= 12) { "Password de keystore demasiado curta (mínimo 12 caracteres)" }
        val store = KeyStore.getInstance("PKCS12")
        store.load(null, password)
        store.setKeyEntry(ALIAS, identity.privateKey, password, identity.chain.toTypedArray())
        // Create with restricted permissions, never overwrite a private key silently.
        val attributes = if (Files.getFileStore(path.parent).supportsFileAttributeView("posix"))
            arrayOf(PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        else emptyArray()
        java.nio.channels.Channels.newOutputStream(Files.newByteChannel(path, setOf(CREATE_NEW, WRITE), *attributes))
            .use { store.store(it, password) }
    }

    fun load(path: Path, password: CharArray): StoredIdentity {
        require(Files.size(path) <= 64 * 1024) { "Keystore demasiado grande" }
        val store = KeyStore.getInstance("PKCS12")
        Files.newInputStream(path).use { store.load(it, password) }
        require(store.size() == 1 && store.isKeyEntry(ALIAS)) { "Keystore de identidade inválido" }
        val privateKey = store.getKey(ALIAS, password) as? PrivateKey ?: error("Chave privada ausente")
        val chain = requireNotNull(store.getCertificateChain(ALIAS)).map { it as X509Certificate }
        return StoredIdentity(privateKey, chain)
    }

    fun writeCertificate(path: Path, certificate: X509Certificate) {
        val body = Base64.getMimeEncoder(64, byteArrayOf(10)).encodeToString(certificate.encoded)
        Files.writeString(path, "-----BEGIN CERTIFICATE-----\n$body\n-----END CERTIFICATE-----\n", CREATE_NEW, WRITE)
    }

    fun readCertificate(path: Path): X509Certificate {
        require(Files.size(path) <= 16 * 1024) { "Certificado demasiado grande" }
        return Files.newInputStream(path).use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
    }

    fun createPrivateDirectory(path: Path) {
        val attributes = if (Files.getFileStore(path.toAbsolutePath().parent).supportsFileAttributeView("posix"))
            arrayOf(PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        else emptyArray()
        Files.createDirectory(path, *attributes)
    }
}
