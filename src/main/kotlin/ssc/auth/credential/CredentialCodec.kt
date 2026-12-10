/*
 * Responsabilidade: Converte credenciais em bytes canónicos/limitados e reconstrói os dados.
 * Ligação: Define bytes assinados e verifica com pública registada. Usado pelo fluxo e proteção ECIES.
 */
package ssc.auth.credential

import ssc.auth.identity.IdentityRole
import ssc.auth.identity.IdentitySignatures
import ssc.auth.identity.PeerIdentity

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.security.PublicKey

/**
 * Length-prefixed encoding inspired by Lab4.2/5-AuthProtocol/Common.message.
 * Uses explicit UTF-8 rather than DataOutputStream.writeUTF (modified UTF-8).
 * The signed bytes include ALL claim fields except the user public key, as
 * required by WA2. The AS MUST compare that field with its registered key.
 */
object CredentialCodec {
    private const val DOMAIN = "SSC-WA2/claim/1"

    fun signingBytes(claim: UserClaim): ByteArray {
        validate(claim)
        return write { out ->
            text(out, DOMAIN)
            text(out, claim.userId)
            out.writeInt(claim.secondaryIds.size)
            claim.secondaryIds.forEach { text(out, it) }
            out.writeInt(claim.attributes.size)
            claim.attributes.toSortedMap().forEach { (key, value) -> text(out, key); text(out, value) }
            text(out, claim.proxyId)
            text(out, claim.authenticationServerId)
            text(out, claim.audience)
            blob(out, claim.nonce)
            out.writeLong(claim.notBefore)
            out.writeLong(claim.expiresAt)
            blob(out, claim.passwordProof)
        }
    }

    fun encode(signed: SignedUserClaim): ByteArray {
        require(signed.signature.size in 8..72)
        return write { out ->
            blob(out, signingBytes(signed.claim))
            blob(out, signed.claim.userPublicKey)
            blob(out, signed.signature)
        }
    }

    fun decode(encoded: ByteArray): SignedUserClaim {
        require(encoded.size in 1..CredentialProtection.MAX_PLAINTEXT_BYTES)
        val outer = DataInputStream(ByteArrayInputStream(encoded))
        val body = blob(outer, CredentialProtection.MAX_PLAINTEXT_BYTES)
        val publicKey = blob(outer, 256)
        val signature = blob(outer, 72)
        require(signature.size >= 8 && outer.available() == 0) { "Credencial incompleta ou dados extra" }
        val input = DataInputStream(ByteArrayInputStream(body))
        require(text(input, 64) == DOMAIN) { "Versão de credencial inválida" }
        val userId = text(input, 128)
        val secondaryCount = input.readInt().also { require(it in 1..8) }
        val secondary = List(secondaryCount) { text(input, 256) }
        val attributeCount = input.readInt().also { require(it in 1..16) }
        val attributes = linkedMapOf<String, String>()
        repeat(attributeCount) {
            val key = text(input, 64)
            require(key !in attributes) { "Atributo repetido" }
            attributes[key] = text(input, 1024)
        }
        val claim = UserClaim(userId, secondary, attributes, text(input, 128), text(input, 128),
            text(input, 128), blob(input, 32), input.readLong(), input.readLong(), blob(input, 32), publicKey)
        require(input.available() == 0) { "Dados extra na credencial" }
        validate(claim)
        require(MessageDigest.isEqual(signingBytes(claim), body)) { "Codificação não canónica" }
        return SignedUserClaim(claim, signature)
    }

    fun verifyRegisteredUser(signed: SignedUserClaim, registeredPublicKey: PublicKey): Boolean =
        MessageDigest.isEqual(signed.claim.userPublicKey, registeredPublicKey.encoded) &&
            IdentitySignatures.verify(registeredPublicKey, signingBytes(signed.claim), signed.signature)

    fun context(proxyId: String, asId: String, nonce: ByteArray): ByteArray {
        PeerIdentity(IdentityRole.PROXY, proxyId)
        PeerIdentity(IdentityRole.AUTH_SERVER, asId)
        require(nonce.size == 32)
        return write { out ->
            text(out, "SSC-WA2/credential-context/1")
            text(out, proxyId); text(out, asId); blob(out, nonce)
        }
    }

    private fun validate(claim: UserClaim) {
        PeerIdentity(IdentityRole.USER, claim.userId)
        PeerIdentity(IdentityRole.PROXY, claim.proxyId)
        PeerIdentity(IdentityRole.AUTH_SERVER, claim.authenticationServerId)
        PeerIdentity(IdentityRole.STREAM_SERVER, claim.audience)
        require(claim.secondaryIds.size in 1..8 && claim.secondaryIds.distinct().size == claim.secondaryIds.size)
        require(claim.secondaryIds.all { validText(it, 256) })
        require(claim.attributes.size in 1..16 && claim.attributes.all {
            validText(it.key, 64) && validText(it.value, 1024)
        })
        require(claim.nonce.size == 32 && claim.passwordProof.size == 32)
        // Bound both values before subtracting, so arithmetic cannot overflow.
        require(claim.notBefore in 0..253402300649L && claim.expiresAt in 0..253402300799L)
        require(claim.expiresAt - claim.notBefore in 30..150) { "Validade deve ser de 30 a 150 segundos" }
        IdentitySignatures.decodePublicKey(claim.userPublicKey)
    }

    private fun validText(value: String, maxBytes: Int) =
        value.isNotEmpty() && value.none { it.isISOControl() } && value.toByteArray(Charsets.UTF_8).size <= maxBytes

    internal fun write(block: (DataOutputStream) -> Unit): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use(block)
        return bytes.toByteArray().also { require(it.size <= CredentialProtection.MAX_PLAINTEXT_BYTES) }
    }

    internal fun blob(out: DataOutputStream, bytes: ByteArray) { out.writeInt(bytes.size); out.write(bytes) }
    internal fun text(out: DataOutputStream, text: String) = blob(out, text.toByteArray(Charsets.UTF_8))
    private fun blob(input: DataInputStream, limit: Int): ByteArray {
        val size = input.readInt()
        require(size in 1..limit && size <= input.available()) { "Comprimento de campo inválido" }
        return ByteArray(size).also(input::readFully)
    }
    private fun text(input: DataInputStream, limit: Int): String = Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(blob(input, limit))).toString()
}
