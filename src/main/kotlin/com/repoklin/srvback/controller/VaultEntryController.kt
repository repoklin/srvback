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

@RestController
@RequestMapping("/api/vault")
class VaultEntryController(private val service: VaultEntryService) {
    @GetMapping
    fun list(@AuthenticationPrincipal user: AuthenticatedUser) =
        ResponseEntity.ok(service.listByUid(user.uid).map(::toResponse))

    @PostMapping
    fun create(@AuthenticationPrincipal user: AuthenticatedUser, @Valid @RequestBody request: VaultEntryRequest) =
        ResponseEntity.ok(
            toResponse(
                service.create(
                    user.uid, request.id, request.kind, request.title, request.algorithm,
                    request.schemaVersion, request.nonce, request.ciphertext, request.favorite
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
                    id, user.uid, request.id, request.kind, request.title, request.algorithm,
                    request.schemaVersion, request.nonce, request.ciphertext, request.favorite
                )
            )
        )

    @DeleteMapping("/{id}")
    fun delete(@PathVariable id: String, @AuthenticationPrincipal user: AuthenticatedUser): ResponseEntity<Map<String, Boolean>> {
        service.delete(id, user.uid)
        return ResponseEntity.ok(mapOf("deleted" to true))
    }

    private fun toResponse(e: com.repoklin.srvback.model.VaultEntry) = VaultEntryResponse(
        e.id, e.kind, e.title, e.algorithm, e.schemaVersion, e.nonce, e.ciphertext,
        e.favorite, e.createdAt.toString(), e.updatedAt.toString()
    )
}
