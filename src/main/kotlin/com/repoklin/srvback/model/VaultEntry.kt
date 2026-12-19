package com.repoklin.srvback.model

import java.time.Instant

enum class VaultKind { CREDENTIAL, CRYPTO, PAYMENT, IDENTITY, NOTE }

/**
 * Opaque, client-encrypted vault record.
 * The backend never receives or persists decrypted vault fields.
 */
data class VaultEntry(
    val id: String,
    val uid: String,
    val keyFingerprint: String,
    val kind: VaultKind,
    val title: String,
    val algorithm: String,
    val schemaVersion: Int,
    val nonce: String,
    val ciphertext: String,
    val favorite: Boolean,
    val createdAt: Instant,
    val updatedAt: Instant
)
