package com.repoklin.srvback.controller

import com.repoklin.srvback.model.VaultKind
import com.repoklin.srvback.service.AuthenticatedUser
import com.repoklin.srvback.service.VaultEntryService
import jakarta.validation.Valid
import jakarta.validation.constraints.Max
import jakarta.validation.constraints.Min
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import org.springframework.http.ResponseEntity
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.*

data class VaultEntryRequest(
    @field:Pattern(regexp = "[a-f0-9]{32}") val id: String,
    @field:Pattern(regexp = "[a-f0-9]{64}") val keyFingerprint: String,
    val kind: VaultKind,
    @field:NotBlank val title: String,
    @field:Pattern(regexp = "AES-256-GCM") val algorithm: String,
    @field:Min(1) @field:Max(1) val schemaVersion: Int,
    @field:NotBlank val nonce: String,
    @field:NotBlank val ciphertext: String,
    val favorite: Boolean = false
)

data class VaultEntryResponse(
    val id: String,
    val keyFingerprint: String,
    val kind: VaultKind,
    val title: String,
    val algorithm: String,
    val schemaVersion: Int,
    val nonce: String,
    val ciphertext: String,
    val favorite: Boolean,
    val createdAt: String,
    val updatedAt: String
)

data class VaultEntryPageResponse(
    val entries: List<VaultEntryResponse>,
    val nextCursor: String?
)

@RestController
@RequestMapping("/api/vault")
class VaultEntryController(private val service: VaultEntryService) {
    @GetMapping
    fun list(@AuthenticationPrincipal user: AuthenticatedUser) =
        ResponseEntity.ok(service.listByUid(user.uid).map(::toResponse))

    @GetMapping("/page")
    fun page(
        @AuthenticationPrincipal user: AuthenticatedUser,
        @RequestParam(defaultValue = "50") limit: Int,
        @RequestParam(required = false) cursor: String?
    ): ResponseEntity<VaultEntryPageResponse> {
        val page = service.pageByUid(user.uid, limit, cursor)
        return ResponseEntity.ok(
            VaultEntryPageResponse(
                entries = page.entries.map(::toResponse),
                nextCursor = page.nextCursor
            )
        )
    }

    @PostMapping
    fun create(@AuthenticationPrincipal user: AuthenticatedUser, @Valid @RequestBody request: VaultEntryRequest) =
        ResponseEntity.ok(
            toResponse(
                service.create(
                    uid = user.uid,
                    id = request.id,
                    keyFingerprint = request.keyFingerprint,
                    kind = request.kind,
                    title = request.title,
                    algorithm = request.algorithm,
                    schemaVersion = request.schemaVersion,
                    nonce = request.nonce,
                    ciphertext = request.ciphertext,
                    favorite = request.favorite
                )
            )
        )

    @PutMapping("/{id}")
    fun update(
        @PathVariable id: String,
        @AuthenticationPrincipal user: AuthenticatedUser,
        @Valid @RequestBody request: VaultEntryRequest
    ) =
        ResponseEntity.ok(
            toResponse(
                service.update(
                    id = id,
                    uid = user.uid,
                    requestId = request.id,
                    keyFingerprint = request.keyFingerprint,
                    kind = request.kind,
                    title = request.title,
                    algorithm = request.algorithm,
                    schemaVersion = request.schemaVersion,
                    nonce = request.nonce,
                    ciphertext = request.ciphertext,
                    favorite = request.favorite
                )
            )
        )

    @DeleteMapping("/{id}")
    fun delete(
        @PathVariable id: String,
        @RequestParam keyFingerprint: String,
        @AuthenticationPrincipal user: AuthenticatedUser
    ): ResponseEntity<Map<String, Boolean>> {
        service.delete(id, user.uid, keyFingerprint)
        return ResponseEntity.ok(mapOf("deleted" to true))
    }

    private fun toResponse(e: com.repoklin.srvback.model.VaultEntry) = VaultEntryResponse(
        id = e.id,
        keyFingerprint = e.keyFingerprint,
        kind = e.kind,
        title = e.title,
        algorithm = e.algorithm,
        schemaVersion = e.schemaVersion,
        nonce = e.nonce,
        ciphertext = e.ciphertext,
        favorite = e.favorite,
        createdAt = e.createdAt.toString(),
        updatedAt = e.updatedAt.toString()
    )
}
