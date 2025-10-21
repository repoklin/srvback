package com.repoklin.srvback.security

import com.repoklin.srvback.model.User
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.userdetails.UserDetails

class CustomUserDetails(
    val id: String,
    private val email: String,
    private val passwordHash: String,
    private val authorities: Collection<GrantedAuthority>
) : UserDetails {

    override fun getAuthorities() = authorities
    override fun getPassword() = passwordHash
    override fun getUsername() = email
    override fun isAccountNonExpired() = true
    override fun isAccountNonLocked() = true
    override fun isCredentialsNonExpired() = true
    override fun isEnabled() = true

    companion object {
        fun fromUser(user: User) = CustomUserDetails(
            id = user.id ?: "",
            email = user.email,
            passwordHash = user.passwordHash,
            authorities = listOf()
        )
    }
}
