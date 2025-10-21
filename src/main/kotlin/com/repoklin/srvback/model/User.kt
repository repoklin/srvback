package com.repoklin.srvback.model

import jakarta.persistence.*
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder

@Entity
@Table(name = "users")
data class User(
    @Id @GeneratedValue(strategy = GenerationType.UUID)
    val id: String? = null,

    @Column(nullable = false, unique = true)
    val email: String,

    @Column(nullable = false)
    var passwordHash: String
) {
    // Criptografa a senha
    fun setPassword(password: String) {
        this.passwordHash = BCryptPasswordEncoder().encode(password)
    }

    // Verifica a senha
    fun checkPassword(password: String): Boolean {
        return BCryptPasswordEncoder().matches(password, this.passwordHash)
    }
}
