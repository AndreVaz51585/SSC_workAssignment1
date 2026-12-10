package ssc.auth.identity

import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith

class IdentitySignaturesTest {    @Test
    fun `signatures reject changed claims and a different participant key`() {
        val user = IdentitySignatures.generateKeyPair()
        val proxy = IdentitySignatures.generateKeyPair()
        val message = "SSC-WA2 test claim user=alice proxy=one nonce=example".toByteArray()
        val signature = IdentitySignatures.sign(user.private, message)
        val imported = IdentitySignatures.decodePublicKey(user.public.encoded)
        assertEquals(user.public, imported)
        assertTrue(IdentitySignatures.verify(imported, message, signature))
        assertFalse(IdentitySignatures.verify(proxy.public, message, signature))
        assertFalse(IdentitySignatures.verify(imported, message + byteArrayOf(1), signature))
        assertFalse(IdentitySignatures.verify(imported, message, ByteArray(12)))
        assertFalse(IdentitySignatures.verify(imported, message, ByteArray(4096)))
    }

    @Test
    fun `identity profile rejects other curves and oversized public keys`() {
        val otherCurve = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp384r1"))
            generateKeyPair()
        }
        assertFailsWith<IllegalArgumentException> { IdentitySignatures.decodePublicKey(otherCurve.public.encoded) }
        assertFailsWith<IllegalArgumentException> { IdentitySignatures.decodePublicKey(ByteArray(4096)) }
        assertFailsWith<IllegalArgumentException> { IdentitySignatures.sign(otherCurve.private, byteArrayOf(1)) }
    }
}
