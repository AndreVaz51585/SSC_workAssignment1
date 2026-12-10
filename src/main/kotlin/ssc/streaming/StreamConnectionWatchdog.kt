package ssc.streaming

import java.io.FilterOutputStream
import java.io.OutputStream
import java.net.Socket
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/** Closes the socket to interrupt blocking I/O; SO_TIMEOUT alone only limits individual reads. */
internal class StreamConnectionWatchdog(
    private val socket: Socket,
    scheduler: ScheduledExecutorService,
    handshakeTimeoutMillis: Long,
    transferIdleMillis: Long,
    private val event: (String) -> Unit,
) : AutoCloseable {
    private val handshakeLimit = TimeUnit.MILLISECONDS.toNanos(handshakeTimeoutMillis)
    private val idleLimit = TimeUnit.MILLISECONDS.toNanos(transferIdleMillis)
    private val started = System.nanoTime()
    private var lastProgress = started
    private var transferring = false
    private var closed = false
    private val interval = minOf(250L, handshakeTimeoutMillis / 4, transferIdleMillis / 4).coerceAtLeast(1)
    private val timer = scheduler.scheduleAtFixedRate(::checkDeadline, interval, interval, TimeUnit.MILLISECONDS)

    @Synchronized fun handshakeCompleted() {
        check(!closed && System.nanoTime() - started < handshakeLimit) { "Handshake deadline exceeded" }
        lastProgress = System.nanoTime()
        transferring = true
    }

    fun monitor(output: OutputStream): OutputStream = object : FilterOutputStream(output) {
        override fun write(value: Int) { out.write(value); progress() }
        override fun write(bytes: ByteArray, offset: Int, length: Int) {
            out.write(bytes, offset, length)
            if (length > 0) progress()
        }
        override fun flush() { out.flush() }
    }

    @Synchronized private fun progress() { if (!closed) lastProgress = System.nanoTime() }

    private fun checkDeadline() {
        val stage = synchronized(this) {
            if (closed) return
            val now = System.nanoTime()
            val expired = if (transferring) now - lastProgress >= idleLimit else now - started >= handshakeLimit
            if (!expired) return
            closed = true
            if (transferring) "transfer" else "handshake"
        }
        // Never hold the monitor while closing a socket on which a worker may be blocked.
        runCatching { socket.close() }
        event("STREAM_CONNECTION_TIMED_OUT stage=$stage")
    }

    override fun close() {
        synchronized(this) { closed = true }
        timer.cancel(false)
    }
}
