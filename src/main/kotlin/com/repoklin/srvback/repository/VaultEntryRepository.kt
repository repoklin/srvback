package com.repoklin.srvback.repository

import com.google.cloud.firestore.Firestore
import com.repoklin.srvback.model.VaultEntry
import com.repoklin.srvback.model.VaultKind
import org.springframework.stereotype.Repository
import java.time.Instant

@Repository
class VaultEntryRepository(private val firestore: Firestore) {
    private fun collection(uid: String) =
        firestore.collection("users").document(uid).collection("vaultEntries")

    fun findAllByUid(uid: String): List<VaultEntry> =
        collection(uid).get().get().documents.mapNotNull { doc -> fromMap(doc.id, uid, doc.data) }
            .sortedWith(compareByDescending<VaultEntry> { it.favorite }.thenByDescending { it.updatedAt })

    /** Creates a new document using the client-generated ID bound into AES-GCM AAD. */
    fun create(entry: VaultEntry): VaultEntry {
        val now = Instant.now()
        val created = entry.copy(createdAt = now, updatedAt = now)
        collection(entry.uid).document(entry.id).create(toMap(created)).get()
        return created
    }

    /** Replaces the encrypted envelope while preserving the original creation timestamp. */
    fun save(entry: VaultEntry): VaultEntry {
        val saved = entry.copy(updatedAt = Instant.now())
        collection(entry.uid).document(entry.id).set(toMap(saved)).get()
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
        "algorithm" to entry.algorithm,
        "schemaVersion" to entry.schemaVersion,
        "nonce" to entry.nonce,
        "ciphertext" to entry.ciphertext,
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
                algorithm = data["algorithm"] as String,
                schemaVersion = (data["schemaVersion"] as Number).toInt(),
                nonce = data["nonce"] as String,
                ciphertext = data["ciphertext"] as String,
                favorite = data["favorite"] as? Boolean ?: false,
                createdAt = Instant.parse(data["createdAt"] as String),
                updatedAt = Instant.parse(data["updatedAt"] as String)
            )
        } catch (_: Exception) { null }
    }
}
