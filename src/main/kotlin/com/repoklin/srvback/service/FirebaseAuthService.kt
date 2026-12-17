package com.repoklin.srvback.service

import com.fasterxml.jackson.databind.ObjectMapper
import com.repoklin.srvback.exception.InvalidCredentialsException
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Service
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

data class FirebaseUserInfo(
    val localId: String,
    val email: String,
    val emailVerified: Boolean
)

@Service
class FirebaseAuthService(
    @Value("\${firebase.web-api-key:}") private val firebaseApiKey: String,
    private val objectMapper: ObjectMapper
) {
    private val httpClient: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(10))
        .build()

    fun verifyIdToken(idToken: String): FirebaseUserInfo {
        if (firebaseApiKey.isBlank() || idToken.isBlank()) {
            throw InvalidCredentialsException()
        }

        val payload = objectMapper.writeValueAsString(mapOf("idToken" to idToken))
        val request = HttpRequest.newBuilder()
            .uri(URI.create("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=$firebaseApiKey"))
            .header("Content-Type", "application/json")
            .timeout(Duration.ofSeconds(10))
            .POST(HttpRequest.BodyPublishers.ofString(payload))
            .build()

        val response = httpClient.send(request, HttpResponse.BodyHandlers.ofString())
        if (response.statusCode() != 200) {
            throw InvalidCredentialsException()
        }

        return parseUserInfo(response.body())
    }

    internal fun parseUserInfo(responseBody: String): FirebaseUserInfo {
        val root = objectMapper.readTree(responseBody)
        val users = root.get("users")
        if (users == null || !users.isArray || users.isEmpty) {
            throw InvalidCredentialsException()
        }

        val firstUser = users[0]
        val localId = firstUser.get("localId")?.asText() ?: throw InvalidCredentialsException()
        val email = firstUser.get("email")?.asText() ?: throw InvalidCredentialsException()
        val emailVerified = firstUser.get("emailVerified")?.asBoolean() ?: false
        val providers = firstUser.get("providerUserInfo")
        val isGoogleAccount = providers?.any { provider ->
            provider.get("providerId")?.asText() == "google.com"
        } == true
        if (!emailVerified || !isGoogleAccount) {
            throw InvalidCredentialsException()
        }

        return FirebaseUserInfo(
            localId = localId,
            email = email,
            emailVerified = emailVerified
        )
    }
}
