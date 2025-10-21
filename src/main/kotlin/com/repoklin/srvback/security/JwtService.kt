package com.repoklin.srvback.security

import io.jsonwebtoken.Jwts
import io.jsonwebtoken.SignatureAlgorithm
import io.jsonwebtoken.security.Keys
import org.springframework.beans.factory.annotation.Value
import org.springframework.security.core.userdetails.UserDetails
import org.springframework.stereotype.Service
import java.util.Base64
import java.util.Date
import javax.crypto.SecretKey

@Service
class JwtService(
    @Value("\${jwt.secret}") private val secret: String,
    @Value("\${jwt.expirationMs}") private val expirationMs: Long
) {

    private val key: SecretKey = Keys.hmacShaKeyFor(Base64.getDecoder().decode(secret))

    fun generateToken(username: String, userId: String): String {
        val now = Date()
        val exp = Date(now.time + expirationMs)
        return Jwts.builder()
            .setSubject(username)
            .claim("id", userId)
            .setIssuedAt(now)
            .setExpiration(exp)
            .signWith(key, SignatureAlgorithm.HS256)
            .compact()
    }

    fun extractUsername(token: String): String =
        Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).body.subject

    fun extractUserId(token: String): String =
        Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).body["id"].toString()

    fun isTokenValid(token: String, userDetails: UserDetails): Boolean {
        val username = extractUsername(token)
        return username == userDetails.username && !isTokenExpired(token)
    }

    private fun isTokenExpired(token: String): Boolean {
        val expiration = Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).body.expiration
        return expiration.before(Date())
    }

    // ===== Métodos Safe =====
    fun extractUsernameSafe(token: String): String? {
        return try {
            extractUsername(token)
        } catch (ex: Exception) {
            null
        }
    }

    fun extractUserIdSafe(token: String): String? {
        return try {
            val id = Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).body["id"]
            if (id != null) id.toString() else null
        } catch (ex: Exception) {
            null
        }
    }

    fun isTokenValidSafe(token: String, userDetails: UserDetails): Boolean {
        return try {
            isTokenValid(token, userDetails)
        } catch (ex: Exception) {
            false
        }
    }
}