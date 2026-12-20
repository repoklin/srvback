package com.repoklin.srvback.exception

import org.springframework.http.HttpStatus
import com.repoklin.srvback.exception.VaultKeyConflictException
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.ControllerAdvice
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.MethodArgumentNotValidException
import org.springframework.http.converter.HttpMessageNotReadableException
import jakarta.validation.ConstraintViolationException

@ControllerAdvice
class GlobalExceptionHandler {
    @ExceptionHandler(IllegalArgumentException::class)
    fun badRequest(ex: IllegalArgumentException) =
        ResponseEntity.status(HttpStatus.BAD_REQUEST).body(mapOf("error" to (ex.message ?: "Invalid request")))
    @ExceptionHandler(
        MethodArgumentNotValidException::class,
        ConstraintViolationException::class,
        HttpMessageNotReadableException::class
    )
    fun invalidRequest() =
        ResponseEntity.status(HttpStatus.BAD_REQUEST).body(mapOf("error" to "Invalid request"))

    @ExceptionHandler(VaultKeyConflictException::class)
    fun vaultKeyConflict(ex: VaultKeyConflictException) =
        ResponseEntity.status(HttpStatus.CONFLICT).body(mapOf("error" to (ex.message ?: "Vault key conflict")))
    @ExceptionHandler(NoSuchElementException::class)
    fun notFound() = ResponseEntity.status(HttpStatus.NOT_FOUND).body(mapOf("error" to "Not found"))
    @ExceptionHandler(Exception::class)
    fun internalError() = ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(mapOf("error" to "Internal server error"))
}
