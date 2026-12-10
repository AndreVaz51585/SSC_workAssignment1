package ssc.evaluation

import ssc.protocol.ProtocolMessageCodec
import ssc.protocol.dto.MessageType
import ssc.protocol.dto.ProtocolMessage
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors

/** Test-only active network adversary, on loopback. It never logs or persists handshake/token bytes. */
class TamperingBridge(private val originPort: Int, private val attack: Attack) : AutoCloseable {
    enum class Attack { CLIENT_SIGNATURE, TAMPER, REPLAY_BLOCK, REORDER_BLOCKS, DROP_BLOCK, TRUNCATE_RECORD, DROP_END, HEADER }
    private val listener = ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))
    val port: Int get() = listener.localPort
    private val worker = Executors.newSingleThreadExecutor()
    @Volatile private var incoming: Socket? = null
    @Volatile private var outgoing: Socket? = null
    private val thread = Thread({ relay() }, "wa2-evaluation-attacker").apply { isDaemon = true; start() }

    private fun relay() {
        try {
            listener.accept().use { client ->
                incoming = client
                client.soTimeout = 5000
                Socket("127.0.0.1", originPort).use { server ->
                    outgoing = server
                    server.soTimeout = 5000
                    worker.submit {
                        try {
                            while (true) {
                                var frame = ProtocolMessageCodec.read(client.getInputStream(), 65536) ?: break
                                if (attack == Attack.CLIENT_SIGNATURE && frame.header.message == MessageType.CLIENT_HELLO)
                                    frame = flip(frame)
                                ProtocolMessageCodec.write(server.getOutputStream(), frame)
                            }
                        } catch (_: Exception) { }
                    }
                    forwardServer(server, client)
                }
            }
        } catch (_: Exception) { /* A closed/truncated/rejected connection is an expected attack outcome. */ }
    }

    private fun forwardServer(server: Socket, client: Socket) {
        var mediaFrames = 0
        var held: ProtocolMessage? = null
        while (true) {
            val frame = ProtocolMessageCodec.read(server.getInputStream(), 65536) ?: return
            if (frame.header.message == MessageType.END_STREAM && attack == Attack.DROP_END) return
            if (frame.header.message == MessageType.MEDIA_BLOCK) mediaFrames++
            // First Type4 is authenticated metadata; second is the first DATA record.
            if (mediaFrames == 2 && frame.header.message == MessageType.MEDIA_BLOCK) {
                when (attack) {
                    Attack.TAMPER -> { ProtocolMessageCodec.write(client.getOutputStream(), flip(frame)); continue }
                    Attack.REPLAY_BLOCK -> {
                        ProtocolMessageCodec.write(client.getOutputStream(), frame)
                        ProtocolMessageCodec.write(client.getOutputStream(), frame)
                        continue
                    }
                    Attack.REORDER_BLOCKS -> { held = frame; continue }
                    Attack.DROP_BLOCK -> continue
                    Attack.TRUNCATE_RECORD -> {
                        client.getOutputStream().write(ProtocolMessageCodec.encodeHeader(frame.header))
                        client.getOutputStream().write(frame.payload.copyOf(frame.payload.size-3))
                        client.getOutputStream().flush()
                        return
                    }
                    Attack.HEADER -> {
                        ProtocolMessageCodec.write(client.getOutputStream(), frame.copy(header=frame.header.copy(version=1)))
                        continue
                    }
                    else -> Unit
                }
            }
            ProtocolMessageCodec.write(client.getOutputStream(), frame)
            held?.let { ProtocolMessageCodec.write(client.getOutputStream(), it); held=null }
        }
    }

    private fun flip(frame: ProtocolMessage) = frame.copy(payload=frame.payload.copyOf().also {
        it[it.lastIndex]=(it.last().toInt() xor 1).toByte()
    })

    override fun close() {
        listener.close()
        incoming?.close()
        outgoing?.close()
        worker.shutdownNow()
        thread.join(1000)
    }
}
