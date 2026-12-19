package com.repoklin.srvback.config

import com.google.auth.oauth2.AccessToken
import com.google.auth.oauth2.GoogleCredentials
import com.google.cloud.firestore.Firestore
import com.google.cloud.firestore.FirestoreOptions
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.appcheck.FirebaseAppCheck
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import java.util.Date

@Configuration
class FirebaseConfig(
    @Value("\${firebase.project-id}") private val projectId: String,
    @Value("\${firebase.database-id:(default)}") private val databaseId: String,
    @Value("\${firebase.emulator-host:}") private val firestoreEmulatorHost: String,
    @Value("\${firebase.auth-emulator-host:}") private val authEmulatorHost: String
) {
    private fun emulatorCredentials() = GoogleCredentials.create(AccessToken("owner", Date(Long.MAX_VALUE)))
    private fun applicationCredentials() = GoogleCredentials.getApplicationDefault()

    @Bean
    fun firebaseApp(): FirebaseApp {
        FirebaseApp.getApps().firstOrNull { it.name == FirebaseApp.DEFAULT_APP_NAME }?.let { return it }
        val credentials = if (authEmulatorHost.isNotBlank()) emulatorCredentials() else applicationCredentials()
        return FirebaseApp.initializeApp(FirebaseOptions.builder().setCredentials(credentials).setProjectId(projectId).build())
    }

    @Bean
    fun firebaseAuth(app: FirebaseApp): FirebaseAuth = FirebaseAuth.getInstance(app)

    @Bean
    fun firebaseAppCheck(app: FirebaseApp): FirebaseAppCheck = FirebaseAppCheck.getInstance(app)

    @Bean
    fun firestore(): Firestore {
        val builder = FirestoreOptions.newBuilder().setProjectId(projectId)
        if (firestoreEmulatorHost.isNotBlank()) {
            val parts = firestoreEmulatorHost.split(":")
            val port = parts.getOrNull(1)?.toIntOrNull()
            require(parts.size == 2 && parts[0].isNotBlank() && port != null && port in 1..65535) {
                "FIRESTORE_EMULATOR_HOST must be host:port"
            }
            builder.setEmulatorHost(firestoreEmulatorHost).setCredentials(emulatorCredentials())
        } else {
            builder.setCredentials(applicationCredentials())
        }
        if (databaseId.isNotBlank() && databaseId != "(default)") builder.setDatabaseId(databaseId)
        return builder.build().service
    }
}
