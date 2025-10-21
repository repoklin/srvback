package com.repoklin.srvback.service

import com.repoklin.srvback.model.Credential
import com.repoklin.srvback.model.User
import com.repoklin.srvback.repository.CredentialRepository
import org.springframework.stereotype.Service

@Service
class CredentialService(
    private val credentialRepository: CredentialRepository
) {
    fun createCredential(user: User, title: String, username: String, password: String): Credential {
        val credential = Credential(
            title = title,
            username = username,
            passwordHash = "",
            user = user
        )
        credential.setPassword(password)
        return credentialRepository.save(credential)
    }

    fun getUserCredentials(user: User): List<Credential> =
        credentialRepository.findAllByUser(user)

    fun deleteCredential(id: String, user: User) {
        val credential = credentialRepository.findById(id).orElseThrow {
            IllegalArgumentException("Credential not found")
        }
        if (credential.user.id != user.id)
            throw IllegalAccessException("You cannot delete another user's credential")

        credentialRepository.delete(credential)
    }


}
