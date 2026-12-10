/* Representação binária limitada/canónica para dados e assinaturas da gestão. Não executa SQL/regras. */
package ssc.auth.api.http

import ssc.auth.api.domain.*
import java.io.*
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.util.Base64

object ManagementCodec {
    const val AUTH_HEADER = "X-SSC-Request"
    const val RESPONSE_HEADER = "X-SSC-Response"
    const val CONTENT_TYPE = "application/vnd.ssc.management-v1"
    const val MAX_BODY = 16 * 1024 + 97
    const val MAX_RESPONSE = 64 * 1024
    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    fun requestContext(auth: ManagementRequestAuth): ByteArray = write { out ->
        text(out, "SSC-WA2/management-context/1")
        text(out, auth.adminId); text(out, auth.asId); text(out, auth.method); text(out, auth.path)
        blob(out, auth.nonce); out.writeLong(auth.issuedAt); out.writeLong(auth.expiresAt); out.writeLong(auth.expectedRevision)
    }
    fun requestSigningBytes(auth: ManagementRequestAuth): ByteArray = write { out ->
        text(out, "SSC-WA2/management-request/1"); blob(out, requestContext(auth)); blob(out, auth.bodyHash)
    }
    fun encodeRequestAuth(auth: ManagementRequestAuth): String = base64(write { out ->
        blob(out, requestContext(auth)); blob(out, auth.bodyHash); blob(out, auth.signature)
    })
    fun decodeRequestAuth(header: String): ManagementRequestAuth {
        val input = header(header)
        val context = blob(input, 2048); val hash = blob(input, 32); val signature = blob(input, 72); end(input)
        val fields = reader(context)
        require(text(fields, 64) == "SSC-WA2/management-context/1")
        val auth = ManagementRequestAuth(text(fields, 128), text(fields, 128), text(fields, 8), text(fields, 512),
            blob(fields, 32), fields.readLong(), fields.readLong(), fields.readLong(), hash, signature)
        end(fields)
        require(auth.nonce.size == 32 && hash.size == 32 && signature.size in 8..72)
        require(MessageDigest.isEqual(requestContext(auth), context))
        return auth
    }
    fun responseSigningBytes(auth: ManagementResponseAuth): ByteArray = write { out ->
        text(out, "SSC-WA2/management-response/1"); text(out, auth.asId); out.writeInt(auth.status)
        blob(out, auth.nonce); blob(out, auth.requestHash); blob(out, auth.bodyHash); out.writeLong(auth.issuedAt)
    }
    fun encodeResponseAuth(auth: ManagementResponseAuth): String = base64(write { out ->
        blob(out, responseSigningBytes(auth)); blob(out, auth.signature)
    })
    fun decodeResponseAuth(header: String): ManagementResponseAuth {
        val input = header(header); val body = blob(input, 2048); val signature = blob(input, 72); end(input)
        val fields = reader(body)
        require(text(fields, 64) == "SSC-WA2/management-response/1")
        val auth = ManagementResponseAuth(text(fields, 128), fields.readInt(), blob(fields, 32), blob(fields, 32),
            blob(fields, 32), fields.readLong(), signature)
        end(fields)
        require(auth.nonce.size == 32 && auth.requestHash.size == 32 && auth.bodyHash.size == 32 && signature.size in 8..72)
        require(MessageDigest.isEqual(responseSigningBytes(auth), body))
        return auth
    }

    fun encodeInput(user: UserInput): ByteArray = write { out ->
        text(out, "SSC-WA2/user-input/1"); text(out, user.userId)
        strings(out, user.secondaryIds); attributes(out, user.attributes)
        text(out, user.status.name); out.writeInt(user.failedAttemptLimit)
        out.writeInt(user.certificateChain.size); user.certificateChain.forEach { blob(out, it) }
        blob(out, user.passwordProof ?: byteArrayOf())
    }.also { require(it.size <= 16 * 1024) }

    fun decodeInput(bytes: ByteArray): UserInput {
        require(bytes.size in 1..16 * 1024)
        val input = reader(bytes); require(text(input, 64) == "SSC-WA2/user-input/1")
        val id = text(input, 128); val ids = strings(input); val attributes = attributes(input)
        val status = AccountStatus.valueOf(text(input, 16)); val limit = input.readInt()
        val chain = List(count(input, 2, 3)) { blob(input, 8192) }
        val proof = blob(input, 32).also { require(it.isEmpty() || it.size == 32) }
        end(input)
        return UserInput(id, ids, attributes, status, limit, chain, if (proof.isEmpty()) null else proof)
    }

    fun encodeResult(result: ManagementResult): ByteArray = write { out ->
        text(out, "SSC-WA2/management-result/1"); out.writeLong(result.revision); out.writeInt(result.users.size)
        result.users.forEach {
            text(out, it.userId); strings(out, it.secondaryIds); attributes(out, it.attributes)
            text(out, it.status.name); out.writeInt(it.failedAttemptLimit); out.writeInt(it.failedAttempts)
        }
    }
    fun decodeResult(bytes: ByteArray): ManagementResult {
        require(bytes.size <= MAX_RESPONSE)
        val input = reader(bytes); require(text(input, 64) == "SSC-WA2/management-result/1")
        val revision = input.readLong().also { require(it >= 0) }
        val users = List(count(input, 0, 100)) {
            UserView(text(input, 128), strings(input), attributes(input), AccountStatus.valueOf(text(input, 16)), input.readInt(), input.readInt())
        }
        end(input); return ManagementResult(revision, users)
    }

    private fun strings(out: DataOutputStream, values: List<String>) { out.writeInt(values.size); values.forEach { text(out, it) } }
    private fun strings(input: DataInputStream) = List(count(input, 0, 8)) { text(input, 256) }
    private fun attributes(out: DataOutputStream, values: Map<String, String>) {
        out.writeInt(values.size); values.toSortedMap().forEach { (key, value) -> text(out, key); text(out, value) }
    }
    private fun attributes(input: DataInputStream): Map<String, String> = buildMap {
        repeat(count(input, 0, 16)) {
            val name = text(input, 64); require(name !in this); put(name, text(input, 1024))
        }
    }
    private fun write(block: (DataOutputStream) -> Unit): ByteArray {
        val bytes = ByteArrayOutputStream(); DataOutputStream(bytes).use(block)
        return bytes.toByteArray().also { require(it.size <= MAX_RESPONSE) }
    }
    private fun text(out: DataOutputStream, value: String) {
        require(Charsets.UTF_8.newEncoder().canEncode(value)); blob(out, value.toByteArray(Charsets.UTF_8))
    }
    private fun blob(out: DataOutputStream, bytes: ByteArray) { out.writeInt(bytes.size); out.write(bytes) }
    private fun blob(input: DataInputStream, limit: Int): ByteArray {
        val size = input.readInt(); require(size in 0..limit && size <= input.available())
        return ByteArray(size).also(input::readFully)
    }
    private fun text(input: DataInputStream, limit: Int) = Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(blob(input, limit))).toString()
    private fun count(input: DataInputStream, minimum: Int, maximum: Int) = input.readInt().also { require(it in minimum..maximum) }
    private fun reader(bytes: ByteArray) = DataInputStream(ByteArrayInputStream(bytes))
    private fun end(input: DataInputStream) { require(input.available() == 0) }
    private fun base64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
    private fun header(value: String): DataInputStream {
        require(value.length in 1..4096)
        return reader(Base64.getDecoder().decode(value))
    }
}
