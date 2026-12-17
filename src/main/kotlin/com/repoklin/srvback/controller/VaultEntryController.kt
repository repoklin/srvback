package com.repoklin.srvback.controller

import com.repoklin.srvback.model.User
import com.repoklin.srvback.model.VaultKind
import com.repoklin.srvback.service.VaultEntryService
import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import org.springframework.http.ResponseEntity
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.*

data class VaultEntryRequest(
    val kind: VaultKind,
    @field:NotBlank val title: String,
    @field:NotBlank val encryptedPayload: String,
    @field:NotBlank val iv: String,
    val favorite: Boolean = false
)

data class VaultEntryResponse(
    val id: String,
    val kind: VaultKind,
    val title: String,
    val encryptedPayload: String,
    val iv: String,
    val favorite: Boolean
)

@RestController
@RequestMapping("/api/vault")
class VaultEntryController(
    private val vaultEntryService: VaultEntryService
) {
    @GetMapping
    fun list(@AuthenticationPrincipal user: User): ResponseEntity<List<VaultEntryResponse>> {
        val entries = vaultEntryService.listByUser(user).map {
            VaultEntryResponse(
                id = it.id!!,
                kind = it.kind,
                title = it.title,
                encryptedPayload = it.encryptedPayload,
                iv = it.iv,
                favorite = it.favorite
            )
        }
        return ResponseEntity.ok(entries)
    }

    @PostMapping
    fun create(
        @AuthenticationPrincipal user: User,
        @Valid @RequestBody request: VaultEntryRequest
    ): ResponseEntity<VaultEntryResponse> {
        val created = vaultEntryService.create(
            user = user,
            kind = request.kind,
            title = request.title,
            encryptedPayload = request.encryptedPayload,
            iv = request.iv,
            favorite = request.favorite
        )
        return ResponseEntity.ok(
            VaultEntryResponse(
                id = created.id!!,
                kind = created.kind,
                title = created.title,
                encryptedPayload = created.encryptedPayload,
                iv = created.iv,
                favorite = created.favorite
            )
        )
    }

    @PutMapping("/{id}")
    fun update(
        @PathVariable id: String,
        @AuthenticationPrincipal user: User,
        @Valid @RequestBody request: VaultEntryRequest
    ): ResponseEntity<VaultEntryResponse> {
        val updated = vaultEntryService.update(
            id = id,
            user = user,
            kind = request.kind,
            title = request.title,
            encryptedPayload = request.encryptedPayload,
            iv = request.iv,
            favorite = request.favorite
        )
        return ResponseEntity.ok(
            VaultEntryResponse(
                id = updated.id!!,
                kind = updated.kind,
                title = updated.title,
                encryptedPayload = updated.encryptedPayload,
                iv = updated.iv,
                favorite = updated.favorite
            )
        )
    }

    @DeleteMapping("/{id}")
    fun delete(
        @PathVariable id: String,
        @AuthenticationPrincipal user: User
    ): ResponseEntity<Map<String, Boolean>> {
        vaultEntryService.delete(id, user)
        return ResponseEntity.ok(mapOf("deleted" to true))
    }
}
