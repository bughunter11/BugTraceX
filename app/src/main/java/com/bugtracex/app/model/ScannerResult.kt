package com.bugtracex.app.model

import java.io.Serializable

data class ScannerResult(
    val target: String,
    val ip: String,
    val statusCode: Int,
    val cdn: String,
    val server: String,
    val port: Int = 80,
    val timestamp: Long = System.currentTimeMillis(),
    val uid: Long = newUid()
) : Serializable {
    companion object {
        private val counter = java.util.concurrent.atomic.AtomicLong(0)
        fun newUid(): Long = counter.incrementAndGet()
    }
}


