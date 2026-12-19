package com.repoklin.srvback.model

import java.time.Instant

enum class VaultKind { CREDENTIAL, CRYPTO, PAYMENT, IDENTITY, NOTE }

data class VaultEntry(
    val id: String,
    val uid: String,
    val kind: VaultKind,
    val title: String,
    val encryptedPayload: String,
    val iv: String,
    val favorite: Boolean,
    val createdAt: Instant,
    val updatedAt: Instant
)
