package com.repoklin.srvback.model

import java.time.Instant

/**
 * Stores only a SHA-256 verifier for a random client-side key, never the key itself.
 */
data class VaultKeyMetadata(
    val uid: String,
    val keyFingerprint: String,
    val schemaVersion: Int,
    val createdAt: Instant
)
