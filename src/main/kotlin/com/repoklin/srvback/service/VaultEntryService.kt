package com.repoklin.srvback.service

import com.repoklin.srvback.model.VaultEntry
import com.repoklin.srvback.model.VaultKind
import com.repoklin.srvback.repository.VaultEntryRepository
import org.springframework.stereotype.Service
import java.time.Instant

@Service
class VaultEntryService(private val repository: VaultEntryRepository) {
    fun listByUid(uid: String): List<VaultEntry> = repository.findAllByUid(uid)

    fun create(uid: String, kind: VaultKind, title: String, encryptedPayload: String, iv: String, favorite: Boolean): VaultEntry {
        validate(title, encryptedPayload, iv)
        return repository.save(VaultEntry(
            id = "", uid = uid, kind = kind, title = title.trim(), encryptedPayload = encryptedPayload,
            iv = iv, favorite = favorite, createdAt = Instant.EPOCH, updatedAt = Instant.now()
        ))
    }

    fun update(id: String, uid: String, kind: VaultKind, title: String, encryptedPayload: String, iv: String, favorite: Boolean): VaultEntry {
        validate(title, encryptedPayload, iv)
        val existing = repository.findById(uid, id) ?: throw NoSuchElementException("Vault entry not found")
        return repository.save(existing.copy(
            kind = kind, title = title.trim(), encryptedPayload = encryptedPayload, iv = iv, favorite = favorite
        ))
    }

    fun delete(id: String, uid: String) {
        if (!repository.delete(uid, id)) throw NoSuchElementException("Vault entry not found")
    }

    private fun validate(title: String, payload: String, iv: String) {
        require(title.isNotBlank() && title.length <= 160) { "Invalid title" }
        require(payload.isNotBlank() && payload.length <= 1_000_000) { "Invalid encrypted payload" }
        require(iv.isNotBlank() && iv.length <= 128) { "Invalid encryption nonce" }
    }
}
