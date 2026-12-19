package com.repoklin.srvback.service

import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseToken
import com.repoklin.srvback.exception.InvalidCredentialsException
import org.springframework.stereotype.Service

data class AuthenticatedUser(val uid: String, val email: String?, val emailVerified: Boolean)

@Service
class FirebaseAuthService(private val firebaseAuth: FirebaseAuth) {
    fun verifyIdToken(idToken: String, checkRevoked: Boolean = true): AuthenticatedUser {
        if (idToken.isBlank() || idToken.length > 16_384) throw InvalidCredentialsException()
        return try {
            val decoded: FirebaseToken = firebaseAuth.verifyIdToken(idToken, checkRevoked)
            val firebase = decoded.claims["firebase"] as? Map<*, *>
            val provider = firebase?.get("sign_in_provider")?.toString()
            val email = decoded.claims["email"] as? String
            val verified = decoded.claims["email_verified"] as? Boolean ?: false
            if (provider != "google.com" || !verified || decoded.uid.isBlank()) throw InvalidCredentialsException()
            AuthenticatedUser(decoded.uid, email, verified)
        } catch (ex: InvalidCredentialsException) { throw ex }
        catch (_: Exception) { throw InvalidCredentialsException() }
    }
}
