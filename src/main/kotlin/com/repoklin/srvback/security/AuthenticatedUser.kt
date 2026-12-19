package com.repoklin.srvback.security

data class AuthenticatedUser(
    val uid: String,
    val email: String?,
    val emailVerified: Boolean
)
