/*
 * Responsabilidade: Define quem é cada participante: papel (USER, PROXY, AS...) e identificador.
 * Ligação: Produz o nome esperado no certificado. Usado por setup, validação e credenciais.
 */
package ssc.auth.identity

/** Distinct roles prevent a valid user certificate from being accepted as an AS. */
enum class IdentityRole { USER, PROXY, AUTH_SERVER, AUTH_ENCRYPTION, STREAM_SERVER, ADMIN }

/**
 * receives @role and @id
 * the id must have a specific format.
 * The id must be a string of 1 to 128 characters, containing only letters, numbers, @, ., _, and -.
 * Each certificate assinged to one has the following format "urn:ssc:wa2:"role_name":"id"
 *
 * */
data class PeerIdentity(val role: IdentityRole, val id: String) {
    init {
        require(id.matches(Regex("[A-Za-z0-9][A-Za-z0-9@._-]{0,127}"))) { "Identificador inválido" }
    }

    val certificateName: String get() = "urn:ssc:wa2:${role.name.lowercase()}:$id"
}
