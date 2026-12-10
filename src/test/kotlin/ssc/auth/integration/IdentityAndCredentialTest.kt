package ssc.auth.integration

import ssc.auth.credential.CredentialCodec
import ssc.auth.credential.CredentialProtection
import ssc.auth.credential.SignedUserClaim
import ssc.auth.credential.UserClaim
import ssc.auth.flow.LocalCredentialPreparation
import ssc.auth.identity.CertificateValidation
import ssc.auth.identity.IdentityRole
import ssc.auth.identity.IdentitySignatures
import ssc.auth.identity.IdentityStore
import ssc.auth.identity.PeerIdentity
import ssc.auth.password.PasswordHashing
import ssc.auth.password.PasswordProof
import ssc.auth.setup.SetupCommand

import java.nio.file.Files
import java.nio.file.Path
import java.security.GeneralSecurityException
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Comparator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class IdentityAndCredentialTest {
    private val now = Instant.parse("2026-12-08T12:00:00Z")
    private val clientChallenge = ByteArray(32) { 7 } // Public, fixed test challenge only.

    private class Fixture(val directory: Path) : AutoCloseable {
        val password = "public-test-keystore-password".toCharArray()
        val root get() = IdentityStore.readCertificate(directory.resolve("trust/root.pem"))
        fun identity(role: IdentityRole) = IdentityStore.load(directory.resolve("identities/${role.name.lowercase()}.p12"), password)
        override fun close() {
            password.fill('\u0000')
            Files.walk(directory).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    private fun fixture(): Fixture {
        val parent = Files.createTempDirectory("wa2-identities-")
        return Fixture(parent.resolve("pki")).also { SetupCommand.create(it.directory, it.password, now) }
    }

    @Test
    fun `persisted identities retain keys and validate expected roles`(): Unit = fixture().use { f ->
        for (peer in SetupCommand.defaultPeers) {
            val identity = f.identity(peer.role)
            val validated = CertificateValidation.validate(identity.chain, f.root, peer, now)
            assertContentEquals(identity.certificate.publicKey.encoded, validated.encoded)
            assertEquals(3, identity.chain.size)
        }
        val user = f.identity(IdentityRole.USER)
        val message = "persistent key proof".toByteArray()
        assertTrue(IdentitySignatures.verify(user.certificate.publicKey, message,
            IdentitySignatures.sign(user.privateKey, message)))
    }

    @Test
    fun `keystores reject wrong passwords and setup never overwrites keys`(): Unit = fixture().use { f ->
        assertFails { IdentityStore.load(f.directory.resolve("identities/user.p12"), "wrong-password".toCharArray()) }
        assertFailsWith<IllegalArgumentException> { SetupCommand.create(f.directory, f.password, now) }
        assertFails { IdentityStore.save(f.directory.resolve("identities/user.p12"), f.password, f.identity(IdentityRole.USER)) }
        if (Files.getFileStore(f.directory).supportsFileAttributeView("posix")) {
            assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(
                Files.getPosixFilePermissions(f.directory.resolve("identities/user.p12"))))
        }
    }

    @Test
    fun `certificates reject wrong identity role trust anchor and expiry`(): Unit = fixture().use { f ->
        val proxy = f.identity(IdentityRole.PROXY)
        assertFails { CertificateValidation.validate(proxy.chain, f.root, PeerIdentity(IdentityRole.PROXY, "another-proxy"), now) }
        assertFails { CertificateValidation.validate(proxy.chain, f.root, PeerIdentity(IdentityRole.USER, "proxy-01"), now) }
        assertFails { CertificateValidation.validate(proxy.chain, f.root, PeerIdentity(IdentityRole.PROXY, "proxy-01"),
            now.plus(15, ChronoUnit.DAYS)) }
        fixture().use { other ->
            assertFails { CertificateValidation.validate(proxy.chain, other.root, PeerIdentity(IdentityRole.PROXY, "proxy-01"), now) }
        }
        val encryption = f.identity(IdentityRole.AUTH_ENCRYPTION)
        assertFails { CertificateValidation.validate(encryption.chain, f.root, PeerIdentity(IdentityRole.AUTH_SERVER, "auth-01"), now) }
    }

    @Test
    fun `a trusted certificate with right identity but wrong key usage is rejected`(): Unit = fixture().use { f ->
        val issuer = IdentityStore.load(f.directory.resolve("offline-ca/issuer.p12"), f.password)
        val keys = IdentitySignatures.generateKeyPair()
        val builder = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
            issuer.certificate, java.math.BigInteger.valueOf(12345), java.util.Date.from(now.minusSeconds(1)),
            java.util.Date.from(now.plusSeconds(3600)), org.bouncycastle.asn1.x500.X500Name("CN=PROXY"), keys.public)
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true,
            org.bouncycastle.asn1.x509.BasicConstraints(false))
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.keyUsage, true,
            org.bouncycastle.asn1.x509.KeyUsage(org.bouncycastle.asn1.x509.KeyUsage.keyAgreement))
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.subjectAlternativeName, false,
            org.bouncycastle.asn1.x509.GeneralNames(org.bouncycastle.asn1.x509.GeneralName(
                org.bouncycastle.asn1.x509.GeneralName.uniformResourceIdentifier,
                PeerIdentity(IdentityRole.PROXY, "proxy-01").certificateName)))
        val signer = org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA")
            .build(issuer.privateKey)
        val certificate = org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(builder.build(signer))
        assertFailsWith<IllegalArgumentException> {
            CertificateValidation.validate(listOf(certificate) + issuer.chain, f.root,
                PeerIdentity(IdentityRole.PROXY, "proxy-01"), now)
        }
    }

    @Test
    fun `ecies randomizes encryption and rejects tampering wrong key and context`() {
        val asKeys = IdentitySignatures.generateKeyPair()
        val other = IdentitySignatures.generateKeyPair()
        val secret = "public test credential".toByteArray()
        val context = "request one".toByteArray()
        val first = CredentialProtection.encrypt(asKeys.public, secret, context)
        val second = CredentialProtection.encrypt(asKeys.public, secret, context)
        assertFalse(first.contentEquals(second))
        assertContentEquals(secret, CredentialProtection.decrypt(asKeys.private, first, context))
        assertFailsWith<GeneralSecurityException> { CredentialProtection.decrypt(other.private, first, context) }
        assertFailsWith<GeneralSecurityException> { CredentialProtection.decrypt(asKeys.private, first, "request two".toByteArray()) }
        val changed = first.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        assertFailsWith<GeneralSecurityException> { CredentialProtection.decrypt(asKeys.private, changed, context) }
        assertFailsWith<IllegalArgumentException> { CredentialProtection.encrypt(asKeys.public, ByteArray(17000), context) }
    }

    @Test
    fun `local client authenticates proxy signs and seals for the as`(): Unit = fixture().use { f ->
        val proxy = f.identity(IdentityRole.PROXY)
        val user = f.identity(IdentityRole.USER)
        val asEncryption = f.identity(IdentityRole.AUTH_ENCRYPTION)
        val offer = LocalCredentialPreparation.createOffer("proxy-01", "auth-01", "stream-01", proxy, f.root, clientChallenge, now)
        val password = "Açores-public-test-password".toCharArray()
        val encrypted = LocalCredentialPreparation.prepare(offer, "proxy-01", "auth-01", "stream-01", clientChallenge,
            "alice@example.test", listOf("alice"), mapOf("course" to "SSC"), password, user, asEncryption.chain, f.root, now)
        val opened = LocalCredentialPreparation.open(encrypted, asEncryption)
        assertEquals("alice@example.test", opened.claim.userId)
        assertContentEquals(offer.nonce, opened.claim.nonce)
        assertContentEquals(PasswordProof.derive("alice@example.test", password), opened.claim.passwordProof)
        assertTrue(CredentialCodec.verifyRegisteredUser(opened, user.certificate.publicKey))
        assertFalse(CredentialCodec.verifyRegisteredUser(opened, proxy.certificate.publicKey))
        assertFalse(encrypted.toString().contains("alice"))
        assertFails { LocalCredentialPreparation.open(encrypted, proxy) }
        assertFails { LocalCredentialPreparation.open(encrypted.copy(proxyId = "other-proxy"), asEncryption) }
        val proofInput = PasswordProof.verifierInput(opened.claim.passwordProof)
        val stored = PasswordHashing.hash(proofInput)
        assertTrue(PasswordHashing.verify(proofInput, stored))
        proofInput.fill('\u0000'); opened.claim.destroyProof(); password.fill('\u0000')
    }

    @Test
    fun `signed proxy offers reject modification expired offers and impersonation`(): Unit = fixture().use { f ->
        val offer = LocalCredentialPreparation.createOffer("proxy-01", "auth-01", "stream-01",
            f.identity(IdentityRole.PROXY), f.root, clientChallenge, now)
        assertFails { LocalCredentialPreparation.validateOffer(offer.copy(nonce = ByteArray(32)), f.root,
            "proxy-01", "auth-01", "stream-01", clientChallenge, now) }
        assertFails { LocalCredentialPreparation.validateOffer(offer, f.root, "proxy-01", "auth-01", "stream-01", clientChallenge, now.plusSeconds(121)) }
        assertFails { LocalCredentialPreparation.validateOffer(offer, f.root, "other-proxy", "auth-01", "stream-01", clientChallenge, now) }
        assertFails { LocalCredentialPreparation.validateOffer(offer.copy(chain = f.identity(IdentityRole.USER).chain), f.root,
            "proxy-01", "auth-01", "stream-01", clientChallenge, now) }
    }

    @Test
    fun `unexpired signed proxy offer cannot be replayed into another client operation`(): Unit = fixture().use { f ->
        val firstChallenge = LocalCredentialPreparation.newClientChallenge()
        val secondChallenge = LocalCredentialPreparation.newClientChallenge()
        assertFalse(firstChallenge.contentEquals(secondChallenge))
        val offer = LocalCredentialPreparation.createOffer("proxy-01", "auth-01", "stream-01",
            f.identity(IdentityRole.PROXY), f.root, firstChallenge, now)
        LocalCredentialPreparation.validateOffer(offer, f.root, "proxy-01", "auth-01", "stream-01", firstChallenge, now)
        // Signature/certificate/time are all valid: the independent client challenge rejects replay.
        assertFailsWith<IllegalArgumentException> {
            LocalCredentialPreparation.validateOffer(offer, f.root, "proxy-01", "auth-01", "stream-01", secondChallenge, now)
        }
        // Replacing the echoed challenge defeats that comparison but invalidates the signed bytes.
        assertFailsWith<IllegalArgumentException> {
            LocalCredentialPreparation.validateOffer(offer.copy(clientChallenge = secondChallenge), f.root,
                "proxy-01", "auth-01", "stream-01", secondChallenge, now)
        }
    }

    @Test
    fun `claim format authenticates fields and rejects malformed encodings`() {
        val user = IdentitySignatures.generateKeyPair()
        val claim = UserClaim("alice@example.test", listOf("alice"), linkedMapOf("z" to "last", "a" to "first"),
            "proxy-01", "auth-01", "stream-01", ByteArray(32) { 1 }, now.epochSecond, now.epochSecond + 120,
            ByteArray(32) { 2 }, user.public.encoded)
        val signed = SignedUserClaim(claim, IdentitySignatures.sign(user.private, CredentialCodec.signingBytes(claim)))
        val bytes = CredentialCodec.encode(signed)
        val decoded = CredentialCodec.decode(bytes)
        assertContentEquals(bytes, CredentialCodec.encode(decoded))
        assertTrue(CredentialCodec.verifyRegisteredUser(decoded, user.public))
        assertFalse(CredentialCodec.verifyRegisteredUser(signed.copy(claim = claim.copy(audience = "other-stream")), user.public))
        assertFails { CredentialCodec.decode(bytes + byteArrayOf(0)) }
        assertFails { CredentialCodec.decode(bytes.copyOf(bytes.size - 1)) }
        assertFails { CredentialCodec.decode(byteArrayOf(127, 127, 127, 127)) }
        assertFails { CredentialCodec.signingBytes(claim.copy(expiresAt = now.epochSecond + 151)) }
        assertFails { CredentialCodec.signingBytes(claim.copy(attributes = emptyMap())) }
    }

    @Test
    fun `password proof is stable per user but changes with user and password`() {
        val password = "public-test-password".toCharArray()
        val first = PasswordProof.derive("alice@example.test", password)
        assertEquals(32, first.size)
        assertContentEquals(first, PasswordProof.derive("alice@example.test", password))
        assertFalse(first.contentEquals(PasswordProof.derive("bob@example.test", password)))
        assertFalse(first.contentEquals(PasswordProof.derive("alice@example.test", "different".toCharArray())))
        assertEquals(44, PasswordProof.verifierInput(first).size)
        password.fill('\u0000')
    }
}
