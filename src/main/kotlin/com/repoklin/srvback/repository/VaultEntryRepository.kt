package com.repoklin.srvback.repository

import com.google.cloud.firestore.Firestore
import com.google.cloud.firestore.Query
import com.repoklin.srvback.model.VaultEntry
import com.repoklin.srvback.model.VaultKind
import org.springframework.stereotype.Repository
import java.time.Instant
import java.util.UUID

@Repository
class VaultEntryRepository(private val firestore: Firestore) {
    private fun collection(uid: String) =
        firestore.collection("users").document(uid).collection("vaultEntries")

    fun findAllByUid(uid: String): List<VaultEntry> =
        collection(uid).get().get().documents.mapNotNull { doc -> fromMap(doc.id, uid, doc.data) }
            .sortedWith(compareByDescending<VaultEntry> { it.favorite }.thenByDescending { it.updatedAt })

    fun save(entry: VaultEntry): VaultEntry {
        val now = Instant.now()
        val id = entry.id.ifBlank { UUID.randomUUID().toString() }
        val createdAt = if (entry.createdAt == Instant.EPOCH) now else entry.createdAt
        val saved = entry.copy(id = id, createdAt = createdAt, updatedAt = now)
        collection(entry.uid).document(id).set(toMap(saved)).get()
        return saved
    }

    fun findById(uid: String, id: String): VaultEntry? {
        val snapshot = collection(uid).document(id).get().get()
        return if (snapshot.exists()) fromMap(snapshot.id, uid, snapshot.data) else null
    }

    fun delete(uid: String, id: String): Boolean {
        val ref = collection(uid).document(id)
        val snapshot = ref.get().get()
        if (!snapshot.exists()) return false
        ref.delete().get()
        return true
    }

    private fun toMap(entry: VaultEntry) = mapOf(
        "kind" to entry.kind.name,
        "title" to entry.title,
        "encryptedPayload" to entry.encryptedPayload,
        "iv" to entry.iv,
        "favorite" to entry.favorite,
        "createdAt" to entry.createdAt.toString(),
        "updatedAt" to entry.updatedAt.toString()
    )

    private fun fromMap(id: String, uid: String, data: Map<String, Any>?): VaultEntry? {
        data ?: return null
        return try {
            VaultEntry(
                id = id,
                uid = uid,
                kind = VaultKind.valueOf(data["kind"] as String),
                title = data["title"] as String,
                encryptedPayload = data["encryptedPayload"] as String,
                iv = data["iv"] as String,
                favorite = data["favorite"] as? Boolean ?: false,
                createdAt = Instant.parse(data["createdAt"] as String),
                updatedAt = Instant.parse(data["updatedAt"] as String)
            )
        } catch (_: Exception) { null }
    }
}
