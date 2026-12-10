/* Opaque browser cookies; pairing codes are one-use and never grant access without AS authentication. */
package ssc.auth.browser

import ssc.auth.token.VerifiedAccessToken
import java.security.SecureRandom
import java.time.Clock
import java.util.Base64

class BrowserSession(val token: String, val verified: VerifiedAccessToken) {
    override fun toString() = "BrowserSession(user=${verified.userId}, token=REDACTED)"
}

data class BrowserView(
    val cookie: String, val csrf: String, val pairingCode: String?,
    val userId: String?, val expiresAt: Long,
) {
    val authenticated: Boolean get() = userId != null
}

class BrowserSessionStore(private val clock: Clock = Clock.systemUTC(), private val maximum: Int = 32) {
    private data class Entry(
        val csrf: String, val pairingCode: String?, val expiresAt: Long,
        val session: BrowserSession? = null, val ready: Boolean = false,
    )
    private val entries = mutableMapOf<String, Entry>()
    private val random = SecureRandom()

    /** Pending cookies are rotated when the browser activates a successful pairing. */
    @Synchronized
    fun view(cookie: String?, create: Boolean = false): BrowserView? {
        removeExpired()
        val entry = cookie?.let(entries::get)
        if (entry == null) {
            if (!create) return null
            check(entries.size < maximum) { "Too many local browser sessions" }
            val id = secret()
            val pending = Entry(secret(), secret(), now() + 120)
            entries[id] = pending
            return pending.view(id)
        }
        if (!entry.ready) return entry.view(requireNotNull(cookie))
        entries.remove(cookie)
        val id = secret()
        val active = entry.copy(csrf = secret(), ready = false)
        entries[id] = active
        return active.view(id)
    }

    @Synchronized
    fun requirePairing(code: String) {
        removeExpired()
        require(code.length == 43 && entries.values.any { it.pairingCode == code && it.session == null }) {
            "Invalid or expired browser pairing"
        }
    }

    @Synchronized
    fun completePairing(code: String, session: BrowserSession) {
        requirePairing(code)
        require(session.verified.expiresAt > now())
        val pending = entries.entries.single { it.value.pairingCode == code }
        entries[pending.key] = pending.value.copy(pairingCode = null, expiresAt = session.verified.expiresAt,
            session = session, ready = true)
    }

    @Synchronized
    fun session(cookie: String?): BrowserSession? {
        removeExpired()
        val entry = cookie?.let(entries::get) ?: return null
        return if (entry.ready) null else entry.session
    }

    @Synchronized
    fun logout(cookie: String, csrf: String): Boolean {
        removeExpired()
        val entry = entries[cookie] ?: return false
        if (entry.csrf != csrf) return false
        entries.remove(cookie)
        return true
    }

    private fun Entry.view(cookie: String) = BrowserView(cookie, csrf, pairingCode, session?.verified?.userId, expiresAt)
    private fun removeExpired() { entries.entries.removeIf { it.value.expiresAt <= now() } }
    private fun now() = clock.instant().epochSecond
    private fun secret() = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(random::nextBytes))
}
