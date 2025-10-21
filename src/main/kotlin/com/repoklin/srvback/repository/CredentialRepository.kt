package com.repoklin.srvback.repository

import com.repoklin.srvback.model.Credential
import com.repoklin.srvback.model.User
import org.springframework.data.jpa.repository.JpaRepository
import org.springframework.stereotype.Repository

@Repository
interface CredentialRepository : JpaRepository<Credential, String> {
    fun findAllByUser(user: User): List<Credential>
}
