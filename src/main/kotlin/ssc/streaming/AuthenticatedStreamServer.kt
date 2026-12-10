/* WA2 origin: verify token/certificates/ECDHE/Finished before opening any media resource. */
package ssc.streaming

import ssc.media.SecureMediaSource
import ssc.protocol.handshake.wa2.ServerStreamHandshake
import ssc.protocol.stream.SecureStreamSender
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.ScheduledThreadPoolExecutor

class AuthenticatedStreamServer(
    address: InetSocketAddress, mediaDirectory: Path, private val handshake: ServerStreamHandshake,
    private val handshakeTimeoutMillis: Long = 15_000,
    private val transferIdleMillis: Long = 30_000,
    private val event: (String) -> Unit = {},
) : AutoCloseable {
    init { require(handshakeTimeoutMillis in 1..60_000 && transferIdleMillis in 1..300_000) }
    private val deadlines = ScheduledThreadPoolExecutor(1) { task ->
        Thread(task, "wa2-stream-deadlines").apply { isDaemon = true }
    }.apply { removeOnCancelPolicy = true }
    private val root = mediaDirectory.toRealPath().also { require(Files.isDirectory(it)) }
    private val listener = ServerSocket().apply { bind(address, 32) }
    private val workers = ThreadPoolExecutor(4, 4, 0, TimeUnit.MILLISECONDS, ArrayBlockingQueue(16))
    private val connections = ConcurrentHashMap.newKeySet<Socket>()
    private val thread = Thread({ acceptConnections() }, "wa2-stream-server").apply { isDaemon = true }
    val port: Int get() = listener.localPort

    fun start(): AuthenticatedStreamServer { thread.start(); return this }

    private fun acceptConnections() {
        while (!listener.isClosed) {
            val socket = try { listener.accept() } catch (_: Exception) { break }
            connections.add(socket)
            try {
                workers.execute {
                    socket.use {
                        try { serve(socket) }
                        catch (_: Exception) { event("STREAM_CONNECTION_CLOSED; invalid handshake, transfer failure or client cancellation") }
                        finally { connections.remove(socket) }
                    }
                }
            } catch (_: java.util.concurrent.RejectedExecutionException) {
                connections.remove(socket)
                socket.close()
            }
        }
    }

    private fun serve(socket: Socket) {
        socket.soTimeout = handshakeTimeoutMillis.toInt()
        StreamConnectionWatchdog(socket, deadlines, handshakeTimeoutMillis, transferIdleMillis, event).use { watchdog ->
            val output = watchdog.monitor(socket.getOutputStream())
            val negotiated = handshake.perform(socket.getInputStream(), output)
            watchdog.handshakeCompleted()
            event("STREAM_REQUEST_ACCEPTED suite=${negotiated.suite} user=${negotiated.userId}")
            SecureMediaSource.open(root, negotiated.session.media, negotiated.session.rangeHeader).use { response ->
                SecureStreamSender(negotiated.session, negotiated.suite.settings())
                    .send(response.body, output, response.metadata, blockSize = 16 * 1024)
            }
            event("STREAM_RESPONSE_COMPLETED")
        }
    }

    override fun close() {
        listener.close()
        connections.forEach { it.close() }
        workers.shutdownNow()
        deadlines.shutdownNow()
    }
}
