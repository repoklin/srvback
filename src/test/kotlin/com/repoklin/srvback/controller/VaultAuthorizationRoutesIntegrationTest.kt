package com.repoklin.srvback.controller

import com.repoklin.srvback.config.SecurityConfig
import com.repoklin.srvback.exception.GlobalExceptionHandler
import com.repoklin.srvback.model.VaultEntry
import com.repoklin.srvback.model.VaultKeyMetadata
import com.repoklin.srvback.model.VaultKeyTransfer
import com.repoklin.srvback.model.VaultKind
import com.repoklin.srvback.repository.VaultEntryPage
import com.repoklin.srvback.security.ApiRateLimitFilter
import com.repoklin.srvback.security.FirebaseAuthenticationFilter
import com.repoklin.srvback.service.AuthenticatedUser
import com.repoklin.srvback.service.VaultEntryService
import com.repoklin.srvback.service.VaultKeyMetadataService
import com.repoklin.srvback.service.VaultKeyTransferService
import jakarta.servlet.FilterChain
import jakarta.servlet.ServletRequest
import jakarta.servlet.ServletResponse
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.BDDMockito
import org.mockito.Mockito
import org.mockito.stubbing.Answer
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest
import org.springframework.boot.test.mock.mockito.MockBean
import org.springframework.context.annotation.Import
import org.springframework.http.MediaType
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication
import org.springframework.test.context.TestPropertySource
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import java.time.Instant

@WebMvcTest(
    controllers = [
        VaultEntryController::class,
        VaultKeyMetadataController::class,
        VaultKeyTransferController::class
    ]
)
@AutoConfigureMockMvc
@Import(SecurityConfig::class, GlobalExceptionHandler::class)
@TestPropertySource(properties = ["app.cors.allowed-origins=http://localhost"])
class VaultAuthorizationRoutesIntegrationTest @Autowired constructor(
    private val mockMvc: MockMvc
) {
    @MockBean
    private lateinit var firebaseAuthenticationFilter: FirebaseAuthenticationFilter

    @MockBean
    private lateinit var apiRateLimitFilter: ApiRateLimitFilter

    @MockBean
    private lateinit var vaultEntryService: VaultEntryService

    @MockBean
    private lateinit var vaultKeyMetadataService: VaultKeyMetadataService

    @MockBean
    private lateinit var vaultKeyTransferService: VaultKeyTransferService

    private val entryId = "a".repeat(32)
    private val transferId = "b".repeat(32)
    private val fingerprint = "f".repeat(64)
    private val nonce = "AAAAAAAAAAAAAAAA"
    private val ciphertext = "AAAAAAAAAAAAAAAAAAAAAA=="

    @BeforeEach
    fun passAuthenticationAndRateLimitFiltersThroughToSpringSecurity() {
        val passThrough = Answer<Any?> { invocation ->
            val request = invocation.getArgument<ServletRequest>(0)
            val response = invocation.getArgument<ServletResponse>(1)
            val chain = invocation.getArgument<FilterChain>(2)
            chain.doFilter(request, response)
            null
        }
        BDDMockito.willAnswer(passThrough).given(firebaseAuthenticationFilter).doFilter(
            any(ServletRequest::class.java),
            any(ServletResponse::class.java),
            any(FilterChain::class.java)
        )
        BDDMockito.willAnswer(passThrough).given(apiRateLimitFilter).doFilter(
            any(ServletRequest::class.java),
            any(ServletResponse::class.java),
            any(FilterChain::class.java)
        )
    }

    @Test
    fun rejectsUnauthenticatedVaultRequestsBeforeCallingServices() {
        mockMvc.perform(get("/api/vault"))
            .andExpect(status().is4xxClientError)

        mockMvc.perform(get("/api/vault/page"))
            .andExpect(status().is4xxClientError)

        mockMvc.perform(post("/api/vault").contentType(MediaType.APPLICATION_JSON).content(entryJson()))
            .andExpect(status().is4xxClientError)

        mockMvc.perform(
            put("/api/vault/$entryId")
                .contentType(MediaType.APPLICATION_JSON)
                .content(entryJson())
        ).andExpect(status().is4xxClientError)

        mockMvc.perform(delete("/api/vault/$entryId?keyFingerprint=$fingerprint"))
            .andExpect(status().is4xxClientError)

        mockMvc.perform(
            post("/api/vault/key/initialize")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"keyFingerprint":"$fingerprint","schemaVersion":1}""")
        ).andExpect(status().is4xxClientError)

        mockMvc.perform(
            post("/api/vault/key-transfers")
                .contentType(MediaType.APPLICATION_JSON)
                .content(transferJson())
        ).andExpect(status().is4xxClientError)

        mockMvc.perform(post("/api/vault/key-transfers/$transferId/claim"))
            .andExpect(status().is4xxClientError)

        Mockito.verifyNoInteractions(
            vaultEntryService,
            vaultKeyMetadataService,
            vaultKeyTransferService
        )
    }

    @Test
    fun listAndPageAlwaysUseTheAuthenticatedPrincipalUid() {
        BDDMockito.given(vaultEntryService.listByUid("owner-a")).willReturn(listOf(entry("owner-a")))
        BDDMockito.given(vaultEntryService.pageByUid("owner-b", 25, null))
            .willReturn(VaultEntryPage(emptyList(), null))

        mockMvc.perform(get("/api/vault").with(asUser("owner-a")))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$[0].id").value(entryId))

        mockMvc.perform(get("/api/vault/page?limit=25").with(asUser("owner-b")))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.entries").isArray)

        Mockito.verify(vaultEntryService).listByUid("owner-a")
        Mockito.verify(vaultEntryService).pageByUid("owner-b", 25, null)
        Mockito.verifyNoMoreInteractions(vaultEntryService)
    }

    @Test
    fun createAndUpdateUseThePrincipalUidEvenWhenPayloadContainsAForgedUid() {
        val requestEntry = entry("owner-a")
        BDDMockito.given(
            vaultEntryService.create(
                "owner-a", entryId, fingerprint, VaultKind.NOTE, "Private note",
                "AES-256-GCM", 1, nonce, ciphertext, true
            )
        ).willReturn(requestEntry)
        BDDMockito.given(
            vaultEntryService.update(
                entryId, "owner-a", entryId, fingerprint, VaultKind.NOTE, "Private note",
                "AES-256-GCM", 1, nonce, ciphertext, true
            )
        ).willReturn(requestEntry.copy(updatedAt = Instant.parse("2026-12-20T12:00:00Z")))

        mockMvc.perform(
            post("/api/vault")
                .with(asUser("owner-a"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(entryJson(forgedUid = "victim-uid"))
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.id").value(entryId))

        mockMvc.perform(
            put("/api/vault/$entryId")
                .with(asUser("owner-a"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(entryJson(forgedUid = "another-victim"))
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.id").value(entryId))

        Mockito.verify(vaultEntryService).create(
            "owner-a", entryId, fingerprint, VaultKind.NOTE, "Private note",
            "AES-256-GCM", 1, nonce, ciphertext, true
        )
        Mockito.verify(vaultEntryService).update(
            entryId, "owner-a", entryId, fingerprint, VaultKind.NOTE, "Private note",
            "AES-256-GCM", 1, nonce, ciphertext, true
        )
    }

    @Test
    fun foreignEntryIdsCannotBeUpdatedOrDeletedAndReturnTheSameNotFoundResponse() {
        BDDMockito.given(
            vaultEntryService.update(
                entryId, "owner-b", entryId, fingerprint, VaultKind.NOTE, "Private note",
                "AES-256-GCM", 1, nonce, ciphertext, true
            )
        ).willThrow(NoSuchElementException("record owned by owner-a"))
        BDDMockito.willThrow(NoSuchElementException("record owned by owner-a"))
            .given(vaultEntryService).delete(entryId, "owner-b", fingerprint)

        mockMvc.perform(
            put("/api/vault/$entryId")
                .with(asUser("owner-b"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(entryJson())
        )
            .andExpect(status().isNotFound)
            .andExpect(jsonPath("$.error").value("Not found"))

        mockMvc.perform(
            delete("/api/vault/$entryId?keyFingerprint=$fingerprint")
                .with(asUser("owner-b"))
        )
            .andExpect(status().isNotFound)
            .andExpect(jsonPath("$.error").value("Not found"))

        Mockito.verify(vaultEntryService).update(
            entryId, "owner-b", entryId, fingerprint, VaultKind.NOTE, "Private note",
            "AES-256-GCM", 1, nonce, ciphertext, true
        )
        Mockito.verify(vaultEntryService).delete(entryId, "owner-b", fingerprint)
    }

    @Test
    fun metadataAndTransferRoutesUseOnlyTheAuthenticatedPrincipalUid() {
        val metadata = VaultKeyMetadata(
            uid = "owner-a",
            keyFingerprint = fingerprint,
            schemaVersion = 1,
            createdAt = Instant.parse("2026-12-20T10:00:00Z")
        )
        val transfer = transfer("owner-a")
        BDDMockito.given(vaultKeyMetadataService.registerOrVerify("owner-a", fingerprint, 1))
            .willReturn(metadata)
        BDDMockito.given(
            vaultKeyTransferService.create(
                "owner-a", transferId, "AES-256-GCM", 1, nonce, ciphertext
            )
        ).willReturn(transfer)
        BDDMockito.given(vaultKeyTransferService.claim("owner-b", transferId))
            .willThrow(NoSuchElementException("transfer belongs to owner-a"))

        mockMvc.perform(
            post("/api/vault/key/initialize")
                .with(asUser("owner-a"))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"keyFingerprint":"$fingerprint","schemaVersion":1,"uid":"victim-uid"}""")
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.keyFingerprint").value(fingerprint))

        mockMvc.perform(
            post("/api/vault/key-transfers")
                .with(asUser("owner-a"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(transferJson())
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.id").value(transferId))

        mockMvc.perform(post("/api/vault/key-transfers/$transferId/claim").with(asUser("owner-b")))
            .andExpect(status().isNotFound)
            .andExpect(jsonPath("$.error").value("Not found"))

        Mockito.verify(vaultKeyMetadataService).registerOrVerify("owner-a", fingerprint, 1)
        Mockito.verify(vaultKeyTransferService).create(
            "owner-a", transferId, "AES-256-GCM", 1, nonce, ciphertext
        )
        Mockito.verify(vaultKeyTransferService).claim("owner-b", transferId)
    }

    @Test
    fun invalidPayloadsAndUnexpectedFailuresKeepNonDisclosingHttpResponses() {
        val invalidEntry = entryJson().replace(
            "\"id\": \"$entryId\"",
            "\"id\": \"not-a-stable-id\""
        )
        mockMvc.perform(
            post("/api/vault")
                .with(asUser("owner-a"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(invalidEntry)
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("Invalid request"))
        Mockito.verifyNoInteractions(vaultEntryService)

        BDDMockito.given(vaultEntryService.listByUid("owner-a"))
            .willThrow(IllegalStateException("sensitive Firestore credential details"))
        mockMvc.perform(get("/api/vault").with(asUser("owner-a")))
            .andExpect(status().isInternalServerError)
            .andExpect(jsonPath("$.error").value("Internal server error"))
    }

    @Test
    fun unknownAndForeignEntryIdsHaveIdenticalNotFoundResponses() {
        val missingId = "c".repeat(32)
        BDDMockito.given(
            vaultEntryService.update(
                entryId, "owner-b", entryId, fingerprint, VaultKind.NOTE, "Private note",
                "AES-256-GCM", 1, nonce, ciphertext, true
            )
        ).willThrow(NoSuchElementException("record belongs to another user"))
        BDDMockito.given(
            vaultEntryService.update(
                missingId, "owner-b", missingId, fingerprint, VaultKind.NOTE, "Private note",
                "AES-256-GCM", 1, nonce, ciphertext, true
            )
        ).willThrow(NoSuchElementException("record does not exist"))

        val foreignUpdate = mockMvc.perform(
            put("/api/vault/$entryId")
                .with(asUser("owner-b"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(entryJson())
        ).andReturn().response
        val missingUpdate = mockMvc.perform(
            put("/api/vault/$missingId")
                .with(asUser("owner-b"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(entryJson(idOverride = missingId))
        ).andReturn().response

        assertEquals(404, foreignUpdate.status)
        assertEquals(foreignUpdate.status, missingUpdate.status)
        assertEquals(foreignUpdate.contentAsString, missingUpdate.contentAsString)

        BDDMockito.willThrow(NoSuchElementException("record belongs to another user"))
            .given(vaultEntryService).delete(entryId, "owner-b", fingerprint)
        BDDMockito.willThrow(NoSuchElementException("record does not exist"))
            .given(vaultEntryService).delete(missingId, "owner-b", fingerprint)

        val foreignDelete = mockMvc.perform(
            delete("/api/vault/$entryId?keyFingerprint=$fingerprint").with(asUser("owner-b"))
        ).andReturn().response
        val missingDelete = mockMvc.perform(
            delete("/api/vault/$missingId?keyFingerprint=$fingerprint").with(asUser("owner-b"))
        ).andReturn().response

        assertEquals(404, foreignDelete.status)
        assertEquals(foreignDelete.status, missingDelete.status)
        assertEquals(foreignDelete.contentAsString, missingDelete.contentAsString)
    }

    @Test
    fun unknownAndForeignKeyTransfersHaveIdenticalNotFoundResponses() {
        val missingTransferId = "c".repeat(32)
        BDDMockito.given(vaultKeyTransferService.claim("owner-b", transferId))
            .willThrow(NoSuchElementException("transfer belongs to a different user"))
        BDDMockito.given(vaultKeyTransferService.claim("owner-b", missingTransferId))
            .willThrow(NoSuchElementException("transfer does not exist"))

        val foreign = mockMvc.perform(
            post("/api/vault/key-transfers/$transferId/claim").with(asUser("owner-b"))
        ).andReturn().response
        val missing = mockMvc.perform(
            post("/api/vault/key-transfers/$missingTransferId/claim").with(asUser("owner-b"))
        ).andReturn().response

        assertEquals(404, foreign.status)
        assertEquals(foreign.status, missing.status)
        assertEquals(foreign.contentAsString, missing.contentAsString)
    }

    @Test
    fun invalidPageBoundariesAndMalformedRequestBodiesReturnGenericBadRequest() {
        BDDMockito.given(vaultEntryService.pageByUid("owner-a", 101, null))
            .willThrow(IllegalArgumentException("Page size must be between 1 and 100"))
        BDDMockito.given(vaultEntryService.pageByUid("owner-a", 25, "invalid-cursor"))
            .willThrow(IllegalArgumentException("Invalid vault page cursor"))

        mockMvc.perform(get("/api/vault/page?limit=101").with(asUser("owner-a")))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("Invalid request"))

        mockMvc.perform(get("/api/vault/page?limit=25&cursor=invalid-cursor").with(asUser("owner-a")))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("Invalid request"))

        val invalidEnum = entryJson().replace("\"kind\": \"NOTE\"", "\"kind\": \"UNKNOWN\"")
        mockMvc.perform(
            post("/api/vault")
                .with(asUser("owner-a"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(invalidEnum)
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("Invalid request"))

        val invalidSchema = entryJson().replace("\"schemaVersion\": 1", "\"schemaVersion\": 2")
        mockMvc.perform(
            post("/api/vault")
                .with(asUser("owner-a"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(invalidSchema)
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("Invalid request"))
    }

    private fun asUser(uid: String) = authentication(
        UsernamePasswordAuthenticationToken(
            AuthenticatedUser(uid, "$uid@example.test", true),
            null,
            listOf(SimpleGrantedAuthority("ROLE_USER"))
        )
    )

    private fun entry(uid: String) = VaultEntry(
        id = entryId,
        uid = uid,
        keyFingerprint = fingerprint,
        kind = VaultKind.NOTE,
        title = "Private note",
        algorithm = "AES-256-GCM",
        schemaVersion = 1,
        nonce = nonce,
        ciphertext = ciphertext,
        favorite = true,
        createdAt = Instant.parse("2026-12-20T10:00:00Z"),
        updatedAt = Instant.parse("2026-12-20T10:00:00Z")
    )

    private fun transfer(uid: String) = VaultKeyTransfer(
        id = transferId,
        uid = uid,
        algorithm = "AES-256-GCM",
        schemaVersion = 1,
        nonce = nonce,
        ciphertext = ciphertext,
        expiresAt = Instant.parse("2026-12-20T10:05:00Z")
    )

    private fun entryJson(forgedUid: String? = null, idOverride: String = entryId): String = """
        {
          "id": "$idOverride",
          "keyFingerprint": "$fingerprint",
          "kind": "NOTE",
          "title": "Private note",
          "algorithm": "AES-256-GCM",
          "schemaVersion": 1,
          "nonce": "$nonce",
          "ciphertext": "$ciphertext",
          "favorite": true,
          "uid": "$forgedUid"
        }
    """.trimIndent()

    private fun transferJson(): String = """
        {
          "id": "$transferId",
          "algorithm": "AES-256-GCM",
          "schemaVersion": 1,
          "nonce": "$nonce",
          "ciphertext": "$ciphertext"
        }
    """.trimIndent()
}
