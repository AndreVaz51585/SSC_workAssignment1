/* Bounded binary framing. Domain-separated canonical bytes are shared by signatures and network codecs. */
package ssc.auth.authentication

import ssc.auth.credential.EncryptedUserClaim
import ssc.auth.flow.ProxyAuthOffer
import java.io.*
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

object AuthenticationCodec {
    const val CONTENT_TYPE = "application/vnd.ssc.authentication-v1"
    const val MAX_MESSAGE = 32 * 1024

    fun requestBytes(request: AuthenticationRequest): ByteArray = encode { out ->
        out.text("SSC-WA2/auth-request/1")
        out.credential(request.credential)
        out.writeLong(request.issuedAt)
        out.writeLong(request.expiresAt)
        out.chain(request.proxyChain)
    }

    fun encodeRequest(request: AuthenticationRequest): ByteArray = encode { out ->
        out.blob(requestBytes(request)); out.blob(request.signature)
    }

    fun decodeRequest(bytes: ByteArray): AuthenticationRequest = decode(bytes) { outer ->
        val body = outer.blob(MAX_MESSAGE)
        val signature = outer.blob(72).also { require(it.size in 8..72) }
        decode(body) { input ->
            require(input.text(64) == "SSC-WA2/auth-request/1")
            AuthenticationRequest(input.credential(), input.readLong(), input.readLong(), input.chain(), signature)
        }.also { require(MessageDigest.isEqual(requestBytes(it), body)) }
    }

    fun responseBytes(response: AuthenticationResponse): ByteArray = encode { out ->
        out.text("SSC-WA2/auth-response/1"); out.text(response.asId)
        out.blob(response.nonce); out.blob(response.requestHash); out.writeLong(response.issuedAt)
        out.writeByte(if (response.accepted) 1 else 0); out.text(response.token); out.chain(response.asChain)
    }

    fun encodeResponse(response: AuthenticationResponse): ByteArray = encode { out ->
        out.blob(responseBytes(response)); out.blob(response.signature)
    }

    fun decodeResponse(bytes: ByteArray): AuthenticationResponse = decode(bytes) { outer ->
        val body = outer.blob(MAX_MESSAGE)
        val signature = outer.blob(72).also { require(it.size in 8..72) }
        decode(body) { input ->
            require(input.text(64) == "SSC-WA2/auth-response/1")
            val asId = input.text(128)
            val nonce = input.blob(32).also { require(it.size == 32) }
            val hash = input.blob(32).also { require(it.size == 32) }
            val time = input.readLong()
            val accepted = input.readUnsignedByte().also { require(it in 0..1) } == 1
            val token = input.text(8192)
            require(accepted == token.isNotEmpty())
            AuthenticationResponse(asId, nonce, hash, time, accepted, token, input.chain(), signature)
        }.also { require(MessageDigest.isEqual(responseBytes(it), body)) }
    }

    fun encodeOffer(offer: ProxyAuthOffer): ByteArray = encode { out ->
        out.text(offer.proxyId); out.text(offer.asId); out.text(offer.audience)
        out.blob(offer.nonce); out.blob(offer.clientChallenge)
        out.writeLong(offer.notBefore); out.writeLong(offer.expiresAt)
        out.chain(offer.chain); out.blob(offer.signature)
    }

    fun decodeOffer(bytes: ByteArray): ProxyAuthOffer = decode(bytes) { input ->
        ProxyAuthOffer(input.text(128), input.text(128), input.text(128), input.blob(32), input.blob(32),
            input.readLong(), input.readLong(), input.chain(), input.blob(72))
    }

    fun encodeCredential(credential: EncryptedUserClaim): ByteArray = encode { it.credential(credential) }
    fun decodeCredential(bytes: ByteArray): EncryptedUserClaim = decode(bytes) { it.credential() }
    fun hash(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    /** Local TCP frames have an independent bound before allocation. */
    fun readFrame(input: DataInputStream): ByteArray {
        val length = input.readInt().also { require(it in 1..MAX_MESSAGE) }
        return ByteArray(length).also(input::readFully)
    }
    fun writeFrame(output: DataOutputStream, bytes: ByteArray) {
        require(bytes.size in 1..MAX_MESSAGE)
        output.writeInt(bytes.size); output.write(bytes); output.flush()
    }

    private fun DataOutputStream.credential(value: EncryptedUserClaim) {
        text(value.proxyId); text(value.asId); blob(value.nonce); blob(value.ciphertext)
    }
    private fun DataInputStream.credential(): EncryptedUserClaim {
        val proxy = text(128); val asId = text(128)
        val nonce = blob(32).also { require(it.size == 32) }
        return EncryptedUserClaim(proxy, asId, nonce, blob(16 * 1024 + 97))
    }
    private fun DataOutputStream.chain(chain: List<X509Certificate>) {
        require(chain.size in 2..3)
        writeInt(chain.size); chain.forEach { blob(it.encoded) }
    }
    private fun DataInputStream.chain(): List<X509Certificate> {
        val count = readInt().also { require(it in 2..3) }
        val factory = CertificateFactory.getInstance("X.509")
        return List(count) {
            ByteArrayInputStream(blob(8192)).use { input ->
                (factory.generateCertificate(input) as X509Certificate).also { require(input.available() == 0) }
            }
        }
    }
    private fun DataOutputStream.text(text: String) = blob(text.toByteArray(Charsets.UTF_8))
    private fun DataInputStream.text(limit: Int): String = Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(blob(limit))).toString()
    private fun DataOutputStream.blob(bytes: ByteArray) { writeInt(bytes.size); write(bytes) }
    private fun DataInputStream.blob(limit: Int): ByteArray {
        val size = readInt().also { require(it in 0..limit && it <= available()) }
        return ByteArray(size).also(::readFully)
    }
    private fun encode(action: (DataOutputStream) -> Unit): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use(action)
        return bytes.toByteArray().also { require(it.size in 1..MAX_MESSAGE) }
    }
    private fun <T> decode(bytes: ByteArray, action: (DataInputStream) -> T): T {
        require(bytes.size in 1..MAX_MESSAGE)
        return DataInputStream(ByteArrayInputStream(bytes)).use { input ->
            action(input).also { require(input.available() == 0) }
        }
    }
}
