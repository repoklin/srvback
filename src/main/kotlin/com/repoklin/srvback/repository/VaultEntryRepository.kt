package com.repoklin.srvback.repository

import com.repoklin.srvback.model.User
import com.repoklin.srvback.model.VaultEntry
import org.springframework.data.jpa.repository.JpaRepository

interface VaultEntryRepository : JpaRepository<VaultEntry, String> {
    fun findAllByUserOrderByFavoriteDescUpdatedAtDesc(user: User): List<VaultEntry>
}
