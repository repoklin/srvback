package com.repoklin.srvback.service

import com.repoklin.srvback.model.VaultKeyMetadata
import com.repoklin.srvback.repository.VaultKeyMetadataRepository
import org.springframework.stereotype.Service

@Service
class VaultKeyMetadataService(
    private val repository: VaultKeyMetadataRepository
) {
    companion object {
        const val CURRENT_SCHEMA_VERSION = 1
        private val FINGERPRINT = Regex("[a-f0-9]{64}")
    }

    fun registerOrVerify(uid: String, fingerprint: String, schemaVersion: Int): VaultKeyMetadata {
        require(uid.isNotBlank()) { "Authenticated Firebase UID is required" }
        require(FINGERPRINT.matches(fingerprint)) { "Invalid vault key fingerprint" }
        require(schemaVersion == CURRENT_SCHEMA_VERSION) { "Unsupported vault key schema version" }
        return repository.registerOrVerify(uid, fingerprint, schemaVersion)
    }
}
