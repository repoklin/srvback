package com.repoklin.srvback.service

import com.repoklin.srvback.model.VaultKeyTransfer
import com.repoklin.srvback.repository.VaultKeyTransferRepository
import org.springframework.stereotype.Service
import java.time.Duration
import java.time.Instant
import java.util.Base64

@Service
class VaultKeyTransferService(
    private val repository: VaultKeyTransferRepository
) {
    companion object {
        const val ALGORITHM = "AES-256-GCM"
        const val SCHEMA_VERSION = 1
        const val TTL_SECONDS = 300L
        private const val EXPECTED_CIPHERTEXT_BYTES = 48
        private val ID_PATTERN = Regex("[a-f0-9]{32}")
    }

    fun create(
        uid: String,
        id: String,
        algorithm: String,
        schemaVersion: Int,
        nonce: String,
        ciphertext: String
    ): VaultKeyTransfer {
        require(uid.isNotBlank()) { "Authenticated Firebase UID is required" }
        require(ID_PATTERN.matches(id)) { "Invalid transfer ID" }
        require(algorithm == ALGORITHM) { "Unsupported key-transfer algorithm" }
        require(schemaVersion == SCHEMA_VERSION) { "Unsupported key-transfer schema version" }

        val nonceBytes = decodeBase64(nonce, "Invalid AES-GCM nonce")
        val ciphertextBytes = decodeBase64(ciphertext, "Invalid encrypted vault key")
        require(nonceBytes.size == 12) { "AES-GCM nonce must be 96 bits" }
        require(ciphertextBytes.size == EXPECTED_CIPHERTEXT_BYTES) {
            "Encrypted vault key must contain exactly 32 key bytes and a 16-byte authentication tag"
        }

        return repository.create(
            VaultKeyTransfer(
                id = id,
                uid = uid,
                algorithm = algorithm,
                schemaVersion = schemaVersion,
                nonce = nonce,
                ciphertext = ciphertext,
                expiresAt = Instant.now().plus(Duration.ofSeconds(TTL_SECONDS))
            )
        )
    }

    fun claim(uid: String, id: String): VaultKeyTransfer {
        require(uid.isNotBlank()) { "Authenticated Firebase UID is required" }
        require(ID_PATTERN.matches(id)) { "Invalid transfer ID" }
        return repository.consume(uid, id)
            ?: throw NoSuchElementException("The transfer code is invalid, expired, or has already been used")
    }

    private fun decodeBase64(value: String, message: String): ByteArray =
        try {
            Base64.getDecoder().decode(value)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException(message)
        }
}
