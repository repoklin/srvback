package com.repoklin.srvback.model

import jakarta.persistence.*
import java.time.Instant

enum class VaultKind {
    CREDENTIAL,
    CRYPTO,
    PAYMENT,
    IDENTITY,
    NOTE
}

@Entity
@Table(name = "vault_entries")
data class VaultEntry(
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    val id: String? = null,

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    var kind: VaultKind,

    @Column(nullable = false, length = 160)
    var title: String,

    @Column(nullable = false, columnDefinition = "TEXT")
    var encryptedPayload: String,

    @Column(nullable = false, length = 64)
    var iv: String,

    @Column(nullable = false)
    var favorite: Boolean = false,

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false)
    val user: User,

    @Column(nullable = false, updatable = false)
    val createdAt: Instant = Instant.now(),

    @Column(nullable = false)
    var updatedAt: Instant = Instant.now()
)
