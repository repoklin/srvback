package com.repoklin.srvback.service

import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseToken
import com.repoklin.srvback.exception.InvalidCredentialsException
import com.repoklin.srvback.security.AuthenticatedUser
import org.springframework.stereotype.Service

@Service
class FirebaseAuthService(private val firebaseAuth: FirebaseAuth) {
    fun verifyIdToken(idToken: String, checkRevoked: Boolean = true): AuthenticatedUser {
        if (idToken.isBlank() || idToken.length > 16_384) throw InvalidCredentialsException()
        return try {
            val decoded: FirebaseToken = firebaseAuth.verifyIdToken(idToken, checkRevoked)
            val provider = decoded.claims["firebase"] as? Map<*, *>
            val signInProvider = provider?.get("sign_in_provider")?.toString()
            val email = decoded.claims["email"] as? String
            val verified = decoded.claims["email_verified"] as? Boolean ?: false
            if (signInProvider != "google.com" || !verified || decoded.uid.isBlank()) {
                throw InvalidCredentialsException()
            }
            AuthenticatedUser(uid = decoded.uid, email = email, emailVerified = verified)
        } catch (ex: InvalidCredentialsException) {
            throw ex
        } catch (_: Exception) {
            throw InvalidCredentialsException()
        }
    }
}
