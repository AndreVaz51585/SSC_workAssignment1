/* Reuses WA1 frame codec; WA2 headers are 2.1, with bounded canonical payloads and signature domains. */
package ssc.protocol.handshake.wa2

import ssc.auth.identity.IdentitySignatures
import ssc.auth.identity.IdentityRole
import ssc.auth.identity.PeerIdentity
import ssc.protocol.ProtocolMessageCodec
import ssc.protocol.dto.*
import ssc.protocol.handshake.HandshakeWire
import java.io.*
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

internal object StreamHandshakeCodec {
    const val MAX_MESSAGE = 65536

    fun clientBytes(hello: StreamClientHello): ByteArray = encode { out ->
        out.text("SSC-WA2/stream-client-hello/1")
        out.text(hello.proxyId)
        out.text(hello.serverId)
        out.text(hello.token)
        out.writeInt(hello.suites.size)
        hello.suites.forEach { out.writeInt(it.wireId) }
        out.blob(hello.ephemeralPublicKey)
        out.blob(hello.nonce)
        out.writeLong(hello.issuedAt)
        out.writeLong(hello.expiresAt)
        out.text(hello.media)
        out.text(hello.range ?: "")
        out.chain(hello.chain)
    }

    fun encodeClient(hello: StreamClientHello): ByteArray = encode { out ->
        out.blob(clientBytes(hello))
        out.blob(hello.signature)
    }
    fun decodeClient(bytes: ByteArray): StreamClientHello = signed(bytes, ::clientBytes) { input, signature ->
        require(input.text(64) == "SSC-WA2/stream-client-hello/1")
        val proxy = input.text(128)
        val server = input.text(128)
        val token = input.text(8192)
        val count = input.readInt().also { require(it in 1..3) }
        val suites = List(count) { StreamSuite.fromWire(input.readInt()) }
        require(suites.distinct().size == count)
        val publicKey = input.blob(256)
        val nonce = input.blob(32).also { require(it.size == 32) }
        val issued = input.readLong()
        val expires = input.readLong()
        val media = input.text(1024)
        val range = input.text(1024).ifEmpty { null }
        PeerIdentity(IdentityRole.PROXY, proxy)
        PeerIdentity(IdentityRole.STREAM_SERVER, server)
        HandshakeWire.validateMedia(media)
        HandshakeWire.validateRange(range)
        IdentitySignatures.decodePublicKey(publicKey)
        StreamClientHello(proxy, server, token, suites, publicKey, nonce, issued, expires, media, range, input.chain(), signature)
    }

    fun serverBytes(hello: StreamServerHello): ByteArray = encode { out ->
        out.text("SSC-WA2/stream-server-hello/1")
        out.text(hello.proxyId)
        out.text(hello.serverId)
        out.writeInt(hello.suite.wireId)
        out.blob(hello.requestHash)
        out.blob(hello.ephemeralPublicKey)
        out.blob(hello.nonce)
        out.writeLong(hello.issuedAt)
        out.writeLong(hello.expiresAt)
        out.chain(hello.chain)
    }
    fun encodeServer(hello: StreamServerHello): ByteArray = encode { out ->
        out.blob(serverBytes(hello))
        out.blob(hello.signature)
    }
    fun decodeServer(bytes: ByteArray): StreamServerHello = signed(bytes, ::serverBytes) { input, signature ->
        require(input.text(64) == "SSC-WA2/stream-server-hello/1")
        val proxy = input.text(128)
        val server = input.text(128)
        val suite = StreamSuite.fromWire(input.readInt())
        val hash = input.blob(48).also { require(it.size == suite.hashBytes) }
        val key = input.blob(256).also { IdentitySignatures.decodePublicKey(it) }
        val nonce = input.blob(32).also { require(it.size == 32) }
        StreamServerHello(proxy, server, suite, hash, key, nonce, input.readLong(), input.readLong(), input.chain(), signature)
    }

    fun finishedBytes(serverNonce: ByteArray): ByteArray = encode { out ->
        out.text("SSC-WA2/stream-ready/1")
        out.blob(serverNonce)
    }
    fun validateFinished(bytes: ByteArray, serverNonce: ByteArray) = decode(bytes) { input ->
        require(input.text(64) == "SSC-WA2/stream-ready/1")
        require(MessageDigest.isEqual(input.blob(32), serverNonce))
    }

    fun frame(type: MessageType, payload: ByteArray) = ProtocolMessage(MessageHeader(2, 1, type, payload.size), payload)
    fun bytes(frame: ProtocolMessage): ByteArray = ProtocolMessageCodec.encodeHeader(frame.header) + frame.payload
    fun write(output: OutputStream, frame: ProtocolMessage) {
        require(frame.payload.size <= MAX_MESSAGE)
        ProtocolMessageCodec.write(output, frame)
    }
    fun read(input: InputStream, type: MessageType): ProtocolMessage {
        val frame = ProtocolMessageCodec.read(input, MAX_MESSAGE) ?: throw EOFException("Stream handshake incomplete")
        require(frame.header.version == 2 && frame.header.release == 1 && frame.header.message == type) { "Unexpected stream handshake message" }
        return frame
    }

    private fun <T> signed(bytes: ByteArray, canonical: (T) -> ByteArray, fields: (DataInputStream, ByteArray) -> T): T = decode(bytes) { outer ->
        val body = outer.blob(MAX_MESSAGE)
        val signature = outer.blob(72).also { require(it.size in 8..72) }
        decode(body) { fields(it, signature) }.also { require(MessageDigest.isEqual(canonical(it), body)) }
    }
    private fun DataOutputStream.chain(chain: List<X509Certificate>) {
        require(chain.size in 2..3)
        writeInt(chain.size)
        chain.forEach { blob(it.encoded) }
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
    private fun DataOutputStream.blob(bytes: ByteArray) {
        writeInt(bytes.size)
        write(bytes)
    }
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
        return DataInputStream(ByteArrayInputStream(bytes)).use { input -> action(input).also { require(input.available() == 0) } }
    }
}
