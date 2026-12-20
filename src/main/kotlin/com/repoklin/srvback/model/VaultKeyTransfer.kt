package com.repoklin.srvback.model

import java.time.Instant

/**
 * A single-use, short-lived, opaque encrypted vault-key transfer.
 * The backend never receives the wrapping key or the vault data key.
 */
data class VaultKeyTransfer(
    val id: String,
    val uid: String,
    val algorithm: String,
    val schemaVersion: Int,
    val nonce: String,
    val ciphertext: String,
    val expiresAt: Instant
)
