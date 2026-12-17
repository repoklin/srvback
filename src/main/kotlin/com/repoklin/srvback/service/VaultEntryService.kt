package com.repoklin.srvback.service

import com.repoklin.srvback.model.User
import com.repoklin.srvback.model.VaultEntry
import com.repoklin.srvback.model.VaultKind
import com.repoklin.srvback.repository.VaultEntryRepository
import org.springframework.stereotype.Service
import java.time.Instant

@Service
class VaultEntryService(
    private val vaultEntryRepository: VaultEntryRepository
) {
    fun listByUser(user: User): List<VaultEntry> =
        vaultEntryRepository.findAllByUserOrderByFavoriteDescUpdatedAtDesc(user)

    fun create(
        user: User,
        kind: VaultKind,
        title: String,
        encryptedPayload: String,
        iv: String,
        favorite: Boolean
    ): VaultEntry {
        val entry = VaultEntry(
            kind = kind,
            title = title.trim().take(160),
            encryptedPayload = encryptedPayload,
            iv = iv,
            favorite = favorite,
            user = user
        )
        return vaultEntryRepository.save(entry)
    }

    fun update(
        id: String,
        user: User,
        kind: VaultKind,
        title: String,
        encryptedPayload: String,
        iv: String,
        favorite: Boolean
    ): VaultEntry {
        val entry = vaultEntryRepository.findById(id).orElseThrow {
            IllegalArgumentException("Vault entry not found")
        }
        if (entry.user.id != user.id) {
            throw IllegalAccessException("Forbidden")
        }
        entry.kind = kind
        entry.title = title.trim().take(160)
        entry.encryptedPayload = encryptedPayload
        entry.iv = iv
        entry.favorite = favorite
        entry.updatedAt = Instant.now()
        return vaultEntryRepository.save(entry)
    }

    fun delete(id: String, user: User) {
        val entry = vaultEntryRepository.findById(id).orElseThrow {
            IllegalArgumentException("Vault entry not found")
        }
        if (entry.user.id != user.id) {
            throw IllegalAccessException("Forbidden")
        }
        vaultEntryRepository.delete(entry)
    }
}
