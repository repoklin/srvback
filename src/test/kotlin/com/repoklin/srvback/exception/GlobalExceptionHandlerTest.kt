package com.repoklin.srvback.exception

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.springframework.http.HttpStatus

class GlobalExceptionHandlerTest {
    private val handler = GlobalExceptionHandler()

    @Test
    fun mapsInvalidRequestsToBadRequest() {
        val response = handler.badRequest(IllegalArgumentException("Invalid vault entry ID"))

        assertEquals(HttpStatus.BAD_REQUEST, response.statusCode)
        assertEquals("Invalid vault entry ID", response.body?.get("error"))
    }

    @Test
    fun mapsFrameworkValidationFailuresToGenericBadRequestWithoutLeakingDetails() {
        val response = handler.invalidRequest()

        assertEquals(HttpStatus.BAD_REQUEST, response.statusCode)
        assertEquals(mapOf("error" to "Invalid request"), response.body)
    }

    @Test
    fun mapsMissingRecordsToNotFoundWithoutLeakingRecordDetails() {
        val response = handler.notFound()

        assertEquals(HttpStatus.NOT_FOUND, response.statusCode)
        assertEquals(mapOf("error" to "Not found"), response.body)
    }

    @Test
    fun mapsUnexpectedFailuresToGenericInternalError() {
        val response = handler.internalError()

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, response.statusCode)
        assertEquals(mapOf("error" to "Internal server error"), response.body)
    }
}
