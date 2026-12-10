/* Fronteira HTTPS: limita/valida pedidos, autentica ADMIN e delega regras ao UserService. */
package ssc.auth.api.http

import com.sun.net.httpserver.*
import ssc.auth.credential.CredentialProtection
import ssc.auth.api.domain.*
import ssc.auth.identity.*
import ssc.auth.api.service.UserService
import java.io.EOFException
import java.net.URLDecoder
import java.nio.charset.StandardCharsets.UTF_8
import java.security.cert.X509Certificate
import java.time.Clock
import java.util.Base64

class ManagementHandlers(
    private val service: UserService,
    private val signingIdentity: StoredIdentity, private val encryptionIdentity: StoredIdentity,
    private val root: X509Certificate, private val asId: String, private val administrators: Set<String>,
    private val clock: Clock = Clock.systemUTC(),
) {
    private data class Response(val status: Int, val body: ByteArray)

    fun handle(exchange: HttpExchange) {
        var auth: ManagementRequestAuth? = null
        var rawHeader: String? = null
        val response = try {
            validateTransport(exchange)
            rawHeader = exchange.requestHeaders[ManagementCodec.AUTH_HEADER]?.singleOrNull()
                ?: throw OperationFailure(403, "signed_request_required")
            auth = ManagementCodec.decodeRequestAuth(rawHeader)
            processRequest(exchange as HttpsExchange, auth)
        } catch (error: Exception) {
            errorResponse(error)
        }
        try {
            sendResponse(exchange, response, auth, rawHeader)
        } catch (_: Exception) {
            // Client disconnected. Never log credential or request contents.
        } finally {
            exchange.close()
        }
    }

    private fun validateTransport(exchange: HttpExchange) {
        require(exchange is HttpsExchange && exchange.sslSession.protocol == "TLSv1.3")
        require(exchange.requestURI.rawQuery == null && exchange.requestURI.rawPath.length <= 512)
    }

    private fun processRequest(exchange: HttpsExchange, auth: ManagementRequestAuth): Response {
        val encrypted = readBody(exchange)
        authenticate(exchange, auth, encrypted)
        val (operation, pathId) = route(exchange.requestMethod, exchange.requestURI.rawPath)
        val input = decodeInput(exchange, auth, operation, encrypted)
        return try {
            val result = dispatch(operation, pathId, input, auth)
            Response(if (operation == UserOperation.CREATE) 201 else 200, ManagementCodec.encodeResult(result))
        } finally {
            input?.clearProof()
        }
    }

    private fun readBody(exchange: HttpExchange): ByteArray {
        val body = exchange.requestBody.readNBytes(ManagementCodec.MAX_BODY + 1)
        if (body.size > ManagementCodec.MAX_BODY) throw OperationFailure(413, "request_too_large")
        return body
    }

    private fun authenticate(exchange: HttpsExchange, auth: ManagementRequestAuth, body: ByteArray) {
        val chain = exchange.sslSession.peerCertificates.map { it as X509Certificate }
        ManagementSecurity.authorize(
            auth, exchange.requestMethod, exchange.requestURI.rawPath, body,
            chain, root, asId, administrators, clock.instant(),
        )
    }

    private fun decodeInput(
        exchange: HttpExchange, auth: ManagementRequestAuth, operation: UserOperation, body: ByteArray,
    ): UserInput? {
        if (operation != UserOperation.CREATE && operation != UserOperation.UPDATE) {
            require(body.isEmpty()) { "Esta operação não aceita corpo" }
            return null
        }
        require(exchange.requestHeaders.getFirst("Content-Type") == ManagementCodec.CONTENT_TYPE)
        val plaintext = CredentialProtection.decrypt(
            encryptionIdentity.privateKey, body, ManagementCodec.requestContext(auth),
        )
        return try { ManagementCodec.decodeInput(plaintext) } finally { plaintext.fill(0) }
    }

    private fun dispatch(
        operation: UserOperation, pathId: String?, input: UserInput?, auth: ManagementRequestAuth,
    ): ManagementResult {
        val receipt = RequestReceipt(
            auth.adminId, Base64.getEncoder().encodeToString(auth.nonce), auth.expiresAt, clock.instant().epochSecond,
        )
        return when (operation) {
            UserOperation.LIST -> service.listUsers(receipt)
            UserOperation.GET -> service.getUser(receipt, requireNotNull(pathId))
            UserOperation.CREATE -> service.createUser(receipt, auth.expectedRevision, requireNotNull(input))
            UserOperation.UPDATE -> service.updateUser(receipt, auth.expectedRevision, requireNotNull(pathId), requireNotNull(input))
            UserOperation.DELETE -> service.deleteUser(receipt, auth.expectedRevision, requireNotNull(pathId))
            UserOperation.UNBLOCK -> service.unblockUser(receipt, auth.expectedRevision, requireNotNull(pathId))
        }
    }

    private fun errorResponse(error: Exception): Response {
        val (status, code) = when (error) {
            is OperationFailure -> error.status to error.code
            is IllegalArgumentException, is EOFException, is java.security.GeneralSecurityException -> 400 to "invalid_request"
            else -> 500 to "operation_failed"
        }
        return Response(status, code.toByteArray(UTF_8))
    }

    private fun sendResponse(
        exchange: HttpExchange, response: Response, auth: ManagementRequestAuth?, rawHeader: String?,
    ) {
        exchange.responseHeaders.set("Content-Type", ManagementCodec.CONTENT_TYPE)
        exchange.responseHeaders.set("Cache-Control", "no-store")
        exchange.responseHeaders.set("X-Content-Type-Options", "nosniff")
        if (auth != null && rawHeader != null) {
            exchange.responseHeaders.set(ManagementCodec.RESPONSE_HEADER, signResponse(response, auth, rawHeader))
        }
        exchange.sendResponseHeaders(response.status, response.body.size.toLong())
        exchange.responseBody.use { it.write(response.body) }
    }

    private fun signResponse(response: Response, auth: ManagementRequestAuth, rawHeader: String): String {
        val metadata = ManagementResponseAuth(
            asId, response.status, auth.nonce, ManagementCodec.sha256(rawHeader.toByteArray(UTF_8)),
            ManagementCodec.sha256(response.body), clock.instant().epochSecond,
        )
        val signed = metadata.copy(signature = IdentitySignatures.sign(
            signingIdentity.privateKey, ManagementCodec.responseSigningBytes(metadata),
        ))
        return ManagementCodec.encodeResponseAuth(signed)
    }

    private fun route(method: String, rawPath: String): Pair<UserOperation, String?> {
        val prefix = "/management/users"
        if (rawPath == prefix) return when (method) {
            "GET" -> UserOperation.LIST to null
            "POST" -> UserOperation.CREATE to null
            else -> throw OperationFailure(405, "method_not_allowed")
        }
        require(rawPath.startsWith("$prefix/"))
        val parts = rawPath.removePrefix("$prefix/").split('/')
        require(parts.size in 1..2)
        val id = URLDecoder.decode(parts[0], UTF_8)
        PeerIdentity(IdentityRole.USER, id)
        if (parts.size == 2) {
            require(parts[1] == "unblock")
            if (method != "POST") throw OperationFailure(405, "method_not_allowed")
            return UserOperation.UNBLOCK to id
        }
        return when (method) {
            "GET" -> UserOperation.GET to id
            "PUT" -> UserOperation.UPDATE to id
            "DELETE" -> UserOperation.DELETE to id
            else -> throw OperationFailure(405, "method_not_allowed")
        }
    }
}
