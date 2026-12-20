package com.repoklin.srvback.service

import com.repoklin.srvback.model.VaultEntry
import com.repoklin.srvback.model.VaultKind
import com.repoklin.srvback.repository.VaultEntryRepository
import com.repoklin.srvback.repository.VaultEntryPage
import org.springframework.stereotype.Service
import java.time.Instant
import java.util.Base64

@Service
class VaultEntryService(private val repository: VaultEntryRepository) {
    companion object {
        const val ENCRYPTION_ALGORITHM = "AES-256-GCM"
        const val CURRENT_SCHEMA_VERSION = 1
        private const val MAX_CIPHERTEXT_BASE64_CHARS = 1_400_000
        private const val NONCE_BYTES = 12
        private const val MIN_GCM_CIPHERTEXT_BYTES = 16
        private val ENTRY_ID = Regex("[a-f0-9]{32}")
        private val KEY_FINGERPRINT = Regex("[a-f0-9]{64}")
    }

    fun listByUid(uid: String): List<VaultEntry> {
        require(uid.isNotBlank()) { "Authenticated Firebase UID is required" }
        return repository.findAllByUid(uid)
    }

    fun pageByUid(uid: String, limit: Int, cursor: String?): VaultEntryPage {
        require(uid.isNotBlank()) { "Authenticated Firebase UID is required" }
        require(limit in 1..100) { "Page size must be between 1 and 100" }
        return repository.findPageByUid(uid, limit, cursor)
    }

    fun create(
        uid: String,
        id: String,
        keyFingerprint: String,
        kind: VaultKind,
        title: String,
        algorithm: String,
        schemaVersion: Int,
        nonce: String,
        ciphertext: String,
        favorite: Boolean
    ): VaultEntry {
        validate(uid, id, keyFingerprint, title, algorithm, schemaVersion, nonce, ciphertext)
        val now = Instant.now()
        return repository.create(
            VaultEntry(
                id = id,
                uid = uid,
                keyFingerprint = keyFingerprint,
                kind = kind,
                title = title.trim(),
                algorithm = algorithm,
                schemaVersion = schemaVersion,
                nonce = nonce,
                ciphertext = ciphertext,
                favorite = favorite,
                createdAt = now,
                updatedAt = now
            )
        )
    }

    fun update(
        id: String,
        uid: String,
        requestId: String,
        keyFingerprint: String,
        kind: VaultKind,
        title: String,
        algorithm: String,
        schemaVersion: Int,
        nonce: String,
        ciphertext: String,
        favorite: Boolean
    ): VaultEntry {
        require(id == requestId) { "Vault entry ID in the URL and payload must match" }
        validate(uid, id, keyFingerprint, title, algorithm, schemaVersion, nonce, ciphertext)
        val existing = repository.findById(uid, id) ?: throw NoSuchElementException("Vault entry not found")
        return repository.save(
            existing.copy(
                keyFingerprint = keyFingerprint,
                kind = kind,
                title = title.trim(),
                algorithm = algorithm,
                schemaVersion = schemaVersion,
                nonce = nonce,
                ciphertext = ciphertext,
                favorite = favorite,
                updatedAt = Instant.now()
            )
        )
    }

    fun delete(id: String, uid: String, keyFingerprint: String) {
        if (!ENTRY_ID.matches(id)) throw IllegalArgumentException("Invalid vault entry ID")
        if (!KEY_FINGERPRINT.matches(keyFingerprint)) throw IllegalArgumentException("Invalid vault key fingerprint")
        if (!repository.delete(uid, id, keyFingerprint)) throw NoSuchElementException("Vault entry not found")
    }

    private fun validate(
        uid: String,
        id: String,
        keyFingerprint: String,
        title: String,
        algorithm: String,
        schemaVersion: Int,
        nonce: String,
        ciphertext: String
    ) {
        require(uid.isNotBlank()) { "Authenticated Firebase UID is required" }
        require(ENTRY_ID.matches(id)) { "Invalid client-generated vault entry ID" }
        require(KEY_FINGERPRINT.matches(keyFingerprint)) { "Invalid vault key fingerprint" }
        require(title.isNotBlank() && title.length <= 160) { "Invalid title" }
        require(algorithm == ENCRYPTION_ALGORITHM) { "Unsupported vault encryption algorithm" }
        require(schemaVersion == CURRENT_SCHEMA_VERSION) { "Unsupported vault schema version" }
        require(nonce.isNotBlank() && ciphertext.isNotBlank()) { "Encrypted payload is incomplete" }
        require(ciphertext.length <= MAX_CIPHERTEXT_BASE64_CHARS) { "Encrypted payload is too large" }

        val nonceBytes = decodeBase64(nonce, "Invalid AES-GCM nonce")
        val ciphertextBytes = decodeBase64(ciphertext, "Invalid AES-GCM ciphertext")
        require(nonceBytes.size == NONCE_BYTES) { "AES-GCM nonce must be 96 bits" }
        require(ciphertextBytes.size >= MIN_GCM_CIPHERTEXT_BYTES) { "AES-GCM ciphertext is missing its authentication tag" }
    }

    private fun decodeBase64(value: String, message: String): ByteArray =
        try {
            Base64.getDecoder().decode(value)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException(message)
        }
}
