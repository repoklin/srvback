package com.repoklin.srvback.service

import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.node.ObjectNode
import com.google.auth.oauth2.AccessToken
import com.google.auth.oauth2.GoogleCredentials
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.auth.FirebaseAuth
import com.repoklin.srvback.exception.InvalidCredentialsException
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.Date
import java.util.UUID

class FirebaseAuthEmulatorIntegrationTest {
    private val mapper = ObjectMapper()
    private val client = HttpClient.newHttpClient()
    private val projectId = "kripta-test"
    private lateinit var firebaseApp: FirebaseApp
    private lateinit var firebaseAuth: FirebaseAuth
    private lateinit var service: FirebaseAuthService

    @BeforeEach
    fun setUp() {
        assumeTrue(!System.getenv("FIREBASE_AUTH_EMULATOR_HOST").isNullOrBlank())
        firebaseApp = FirebaseApp.initializeApp(
            FirebaseOptions.builder()
                .setProjectId(projectId)
                .setCredentials(
                    GoogleCredentials.create(
                        AccessToken("owner", Date(Long.MAX_VALUE))
                    )
                )
                .build(),
            "auth-emulator-test-${UUID.randomUUID()}"
        )
        firebaseAuth = FirebaseAuth.getInstance(firebaseApp)
        service = FirebaseAuthService(firebaseAuth)
    }

    @AfterEach
    fun tearDown() {
        if (::firebaseApp.isInitialized) firebaseApp.delete()
    }

    @Test
    fun acceptsGoogleProviderTokenIssuedByAuthenticationEmulator() {
        val identity = googleIdentity("google-${UUID.randomUUID()}@example.test", true)
        val verified = service.verifyIdToken(identity.idToken)

        assertEquals(identity.uid, verified.uid)
        assertEquals(identity.email, verified.email)
        assertEquals(true, verified.emailVerified)
    }

    @Test
    fun rejectsEmailPasswordTokenIssuedByAuthenticationEmulator() {
        val email = "password-${UUID.randomUUID()}@example.test"
        val response = postJson(
            emulatorUrl("accounts:signUp"),
            mapper.writeValueAsString(
                mapOf(
                    "email" to email,
                    "password" to "StrongTestPassword123!",
                    "returnSecureToken" to true
                )
            )
        )
        val token = mapper.readTree(response).get("idToken").asText()

        assertThrows(InvalidCredentialsException::class.java) {
            service.verifyIdToken(token)
        }
    }

    @Test
    fun rejectsUnverifiedGoogleIdentityIssuedByAuthenticationEmulator() {
        val identity = googleIdentity("unverified-${UUID.randomUUID()}@example.test", false)
        assertThrows(InvalidCredentialsException::class.java) {
            service.verifyIdToken(identity.idToken)
        }
    }

    @Test
    fun rejectsExpiredAndWrongProjectEmulatorTokens() {
        val identity = googleIdentity("claims-${UUID.randomUUID()}@example.test", true)

        val expired = rewriteClaim(identity.idToken) { claims ->
            claims.put("exp", (System.currentTimeMillis() / 1000L) - 60L)
        }
        assertThrows(InvalidCredentialsException::class.java) {
            service.verifyIdToken(expired, checkRevoked = false)
        }

        val wrongProject = rewriteClaim(identity.idToken) { claims ->
            claims.put("aud", "a-different-firebase-project")
            claims.put("iss", "https://securetoken.google.com/a-different-firebase-project")
        }
        assertThrows(InvalidCredentialsException::class.java) {
            service.verifyIdToken(wrongProject, checkRevoked = false)
        }
    }

    @Test
    fun rejectsRevokedGoogleTokenWhenRevocationCheckingIsEnabled() {
        val identity = googleIdentity("revoked-${UUID.randomUUID()}@example.test", true)
        firebaseAuth.revokeRefreshTokens(identity.uid)

        assertThrows(InvalidCredentialsException::class.java) {
            service.verifyIdToken(identity.idToken, checkRevoked = true)
        }
    }

    private data class EmulatorIdentity(
        val uid: String,
        val email: String,
        val idToken: String
    )

    private fun googleIdentity(email: String, emailVerified: Boolean): EmulatorIdentity {
        val fakeGoogleIdToken = mapper.writeValueAsString(
            mapOf(
                "sub" to "google-sub-${UUID.randomUUID()}",
                "email" to email,
                "email_verified" to emailVerified,
                "name" to "Kripta Emulator User"
            )
        )
        val postBody = "id_token=" + URLEncoder.encode(fakeGoogleIdToken, StandardCharsets.UTF_8) +
            "&providerId=google.com"
        val response = postJson(
            emulatorUrl("accounts:signInWithIdp"),
            mapper.writeValueAsString(
                mapOf(
                    "postBody" to postBody,
                    "requestUri" to "http://localhost",
                    "returnIdpCredential" to true,
                    "returnSecureToken" to true
                )
            )
        )
        val node = mapper.readTree(response)
        return EmulatorIdentity(
            uid = node.get("localId").asText(),
            email = node.get("email").asText(),
            idToken = node.get("idToken").asText()
        )
    }

    private fun rewriteClaim(token: String, mutate: (ObjectNode) -> Unit): String {
        val segments = token.split(".")
        require(segments.size == 3) { "Authentication Emulator token must be a JWT" }
        val payload = mapper.readTree(Base64.getUrlDecoder().decode(segments[1])) as ObjectNode
        mutate(payload)
        val encodedPayload = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(mapper.writeValueAsBytes(payload))
        return "${segments[0]}.$encodedPayload.${segments[2]}"
    }

    private fun emulatorUrl(operation: String): String {
        val host = System.getenv("FIREBASE_AUTH_EMULATOR_HOST")
        val apiKey = "kripta-emulator-api-key"
        return "http://$host/identitytoolkit.googleapis.com/v1/$operation?key=$apiKey"
    }

    private fun postJson(url: String, json: String): String {
        val request = HttpRequest.newBuilder(URI(url))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(json))
            .build()
        val response = client.send(request, HttpResponse.BodyHandlers.ofString())
        check(response.statusCode() in 200..299) {
            "Authentication Emulator returned HTTP ${response.statusCode()}: ${response.body()}"
        }
        return response.body()
    }
}
