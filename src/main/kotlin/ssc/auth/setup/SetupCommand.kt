/*
 * Responsabilidade: Prepara offline CA raiz/emissora e identidades de demonstração.
 * Ligação: Chamado por Main.kt em setup-identities. Usa IdentityStore para persistir; não faz login.
 */
package ssc.auth.setup

import ssc.auth.identity.IdentityRole
import ssc.auth.identity.IdentitySignatures
import ssc.auth.identity.IdentityStore
import ssc.auth.identity.PeerIdentity
import ssc.auth.identity.StoredIdentity

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Date

/** Offline development PKI setup. Runtime services must NOT load the CA private stores. */
object SetupCommand {
    private val provider = BouncyCastleProvider()
    private val random = SecureRandom()
    val defaultPeers = listOf(
        PeerIdentity(IdentityRole.USER, "alice@example.test"),
        PeerIdentity(IdentityRole.PROXY, "proxy-01"),
        PeerIdentity(IdentityRole.AUTH_SERVER, "auth-01"),
        PeerIdentity(IdentityRole.AUTH_ENCRYPTION, "auth-01"),
        PeerIdentity(IdentityRole.STREAM_SERVER, "stream-01"),
        PeerIdentity(IdentityRole.ADMIN, "admin-01"),
    )

    fun run(args: Array<String>) {
        require(args.size == 1) { "Uso: setup-identities <diretoria-nova>" }
        val console = System.console() ?: error("Executar num terminal interativo; passwords não são argumentos")
        val password = console.readPassword("Password dos keystores de desenvolvimento (mínimo 12 caracteres): ")
            ?: error("Leitura cancelada")
        try {
            create(Path.of(args[0]), password)
            println("Identidades locais preparadas. Privadas em PKCS#12; distribuir só o material público necessário.")
        } finally { password.fill('\u0000') }
    }

    fun create(directory: Path, password: CharArray, now: Instant = Instant.now()) {
        require(password.size >= 12)
        val root = directory.toAbsolutePath()
        require(!Files.exists(root)) { "A diretoria de destino já existe; não sobrescrever identidades" }
        IdentityStore.createPrivateDirectory(root)
        listOf("offline-ca", "trust", "identities", "public").forEach {
            IdentityStore.createPrivateDirectory(root.resolve(it))
        }
        val rootPair = IdentitySignatures.generateKeyPair()
        val rootName = X500Name("CN=SSC WA2 Development Root")
        val rootCert = issue(rootName, rootName, rootPair, rootPair, now, 365, 1, null)
        val issuerPair = IdentitySignatures.generateKeyPair()
        val issuerName = X500Name("CN=SSC WA2 Development Issuer")
        val issuerCert = issue(issuerName, rootName, issuerPair, rootPair, now, 90, 0, null)
        IdentityStore.save(root.resolve("offline-ca/root.p12"), password, StoredIdentity(rootPair.private, listOf(rootCert)))
        IdentityStore.save(root.resolve("offline-ca/issuer.p12"), password,
            StoredIdentity(issuerPair.private, listOf(issuerCert, rootCert)))
        IdentityStore.writeCertificate(root.resolve("trust/root.pem"), rootCert)
        IdentityStore.writeCertificate(root.resolve("trust/issuer.pem"), issuerCert)
        for (peer in defaultPeers) {
            val pair = IdentitySignatures.generateKeyPair()
            val certificate = issue(X500Name("CN=${peer.role.name}"), issuerName, pair, issuerPair, now, 14, null, peer)
            val name = peer.role.name.lowercase()
            IdentityStore.save(root.resolve("identities/$name.p12"), password,
                StoredIdentity(pair.private, listOf(certificate, issuerCert, rootCert)))
            IdentityStore.writeCertificate(root.resolve("public/$name.pem"), certificate)
        }
    }

    /** Offline enrolment material for another user; never run inside the online AS service. */
    fun issueUser(pki: Path, issuerPassword: CharArray, userId: String, destination: Path,
                  userPassword: CharArray, now: Instant = Instant.now()) {
        val peer = PeerIdentity(IdentityRole.USER, userId)
        val root = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
        val issuer = IdentityStore.load(pki.resolve("offline-ca/issuer.p12"), issuerPassword)
        require(issuer.certificate.basicConstraints == 0 && issuer.chain.last() == root)
        issuer.certificate.checkValidity(Date.from(now))
        issuer.certificate.verify(root.publicKey)
        require(userPassword.size >= 12 && !Files.exists(destination))
        IdentityStore.createPrivateDirectory(destination.toAbsolutePath())
        val pair = IdentitySignatures.generateKeyPair()
        val name = X500Name.getInstance(issuer.certificate.subjectX500Principal.encoded)
        val cert = issue(X500Name("CN=USER"), name, pair, KeyPair(issuer.certificate.publicKey, issuer.privateKey),
            now, 14, null, peer)
        IdentityStore.save(destination.resolve("user.p12"), userPassword, StoredIdentity(pair.private, listOf(cert) + issuer.chain))
        IdentityStore.writeCertificate(destination.resolve("user.pem"), cert)
    }

    fun runIssueUser(args: Array<String>) {
        require(args.size == 3) { "Uso: issue-user <pkiDir> <userId> <diretoria-nova>" }
        val console = System.console() ?: error("Executar num terminal interativo")
        val issuerPassword = console.readPassword("Password do keystore da CA emissora: ") ?: error("Cancelado")
        try {
            val userPassword = console.readPassword("Password do novo keystore do utilizador: ") ?: error("Cancelado")
            try { issueUser(Path.of(args[0]), issuerPassword, args[1], Path.of(args[2]), userPassword) }
            finally { userPassword.fill('\u0000') }
        } finally { issuerPassword.fill('\u0000') }
        println("Identidade USER criada; entregar o keystore ao utilizador e só o certificado público ao registo.")
    }

    private fun issue(
        subject: X500Name, issuer: X500Name, pair: KeyPair, issuerPair: KeyPair,
        now: Instant, validityDays: Long, caDepth: Int?, peer: PeerIdentity?,
    ): X509Certificate {
        val serial = BigInteger(159, random).setBit(158)
        val builder = JcaX509v3CertificateBuilder(issuer, serial,
            Date.from(now.minusSeconds(60)), Date.from(now.plus(validityDays, ChronoUnit.DAYS)), subject, pair.public)
        builder.addExtension(Extension.basicConstraints, true,
            if (caDepth != null) BasicConstraints(caDepth) else BasicConstraints(false))
        val usage = if (caDepth != null) KeyUsage.keyCertSign or KeyUsage.cRLSign
            else if (peer?.role == IdentityRole.AUTH_ENCRYPTION) KeyUsage.keyAgreement else KeyUsage.digitalSignature
        builder.addExtension(Extension.keyUsage, true, KeyUsage(usage))
        if (peer != null) {
            val names = mutableListOf(GeneralName(GeneralName.uniformResourceIdentifier, peer.certificateName))
            if (peer.role == IdentityRole.AUTH_SERVER) {
                names += GeneralName(GeneralName.dNSName, "localhost")
                names += GeneralName(GeneralName.dNSName, "auth-server")
                names += GeneralName(GeneralName.iPAddress, "127.0.0.1")
                builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
            } else if (peer.role == IdentityRole.PROXY || peer.role == IdentityRole.ADMIN) {
                builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
            }
            builder.addExtension(Extension.subjectAlternativeName, false, GeneralNames(names.toTypedArray()))
        }
        val signer = JcaContentSignerBuilder("SHA256withECDSA").setProvider(provider).build(issuerPair.private)
        return JcaX509CertificateConverter().setProvider(provider).getCertificate(builder.build(signer))
    }
}
