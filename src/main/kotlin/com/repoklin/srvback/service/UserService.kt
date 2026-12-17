package com.repoklin.srvback.service

import com.repoklin.srvback.exception.EmailAlreadyExistsException
import com.repoklin.srvback.exception.InvalidCredentialsException
import com.repoklin.srvback.exception.UserNotFoundException
import com.repoklin.srvback.model.User
import com.repoklin.srvback.repository.UserRepository
import org.springframework.stereotype.Service

@Service
class UserService(private val userRepository: UserRepository) {

    fun createUser(email: String, password: String): User {
        if (userRepository.findByEmail(email) != null) {
            throw EmailAlreadyExistsException()
        }
        val user = User(email = email, passwordHash = "")
        user.setPassword(password)
        return userRepository.save(user)
    }

    fun findById(id: String): User {
        return userRepository.findById(id).orElseThrow {
            UserNotFoundException()
        }
    }

    fun login(email: String, password: String): User {
        val user = userRepository.findByEmail(email) ?: throw InvalidCredentialsException()
        if (!user.checkPassword(password)) {
            throw InvalidCredentialsException()
        }
        return user
    }

    fun findOrCreateExternalUser(email: String): User {
        val existing = userRepository.findByEmail(email)
        if (existing != null) return existing
        val user = User(email = email, passwordHash = "")
        user.setPassword(java.util.UUID.randomUUID().toString())
        return userRepository.save(user)
    }
}
