package com.repoklin.srvback.config

import com.repoklin.srvback.security.FirebaseAuthenticationFilter
import com.repoklin.srvback.security.ApiRateLimitFilter
import com.repoklin.srvback.security.LocalFixedWindowRateLimiter
import org.springframework.boot.web.servlet.FilterRegistrationBean
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.HttpMethod
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
import org.springframework.security.config.http.SessionCreationPolicy
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter
import org.springframework.web.cors.CorsConfiguration
import org.springframework.web.cors.CorsConfigurationSource
import org.springframework.web.cors.UrlBasedCorsConfigurationSource
import java.net.URI
import java.util.Locale

@Configuration
@EnableWebSecurity
class SecurityConfig(
    private val firebaseAuthenticationFilter: FirebaseAuthenticationFilter,
    private val apiRateLimitFilter: ApiRateLimitFilter,
    @Value("\${app.cors.allowed-origins}") private val allowedOrigins: String
) {
    private val explicitAllowedOrigins = parseAllowedOrigins(allowedOrigins)

    @Bean
    fun localFixedWindowRateLimiter(): LocalFixedWindowRateLimiter =
        LocalFixedWindowRateLimiter()

    @Bean
    fun filterChain(http: HttpSecurity): SecurityFilterChain {
        http.cors { it.configurationSource(corsConfigurationSource()) }
            .csrf { it.disable() }
            .sessionManagement { it.sessionCreationPolicy(SessionCreationPolicy.STATELESS) }
            .authorizeHttpRequests { auth ->
                auth.requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                    .requestMatchers("/api/auth/firebase", "/actuator/health").permitAll()
                    .anyRequest().authenticated()
            }
            .addFilterBefore(firebaseAuthenticationFilter, UsernamePasswordAuthenticationFilter::class.java)
            .addFilterAfter(apiRateLimitFilter, FirebaseAuthenticationFilter::class.java)
        return http.build()
    }

    /**
     * Keep the limiter inside Spring Security, after FirebaseAuthenticationFilter.
     * Registering it in the outer servlet chain would run it before the verified UID exists.
     */
    @Bean
    fun apiRateLimitFilterRegistration(filter: ApiRateLimitFilter): FilterRegistrationBean<ApiRateLimitFilter> =
        FilterRegistrationBean(filter).apply {
            isEnabled = false
        }

    @Bean
    fun corsConfigurationSource(): CorsConfigurationSource {
        val config = CorsConfiguration()
        config.allowedOrigins = explicitAllowedOrigins
        config.allowedMethods = listOf("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
        config.allowedHeaders = listOf("Authorization", "Content-Type", "X-Firebase-AppCheck")
        config.allowCredentials = false
        val source = UrlBasedCorsConfigurationSource()
        source.registerCorsConfiguration("/**", config)
        return source
    }

    /**
     * Accept only exact HTTP(S) origins. Wildcard patterns and URL paths are not
     * valid API origins and must fail during application startup, not silently
     * widen the browser trust boundary.
     */
    private fun parseAllowedOrigins(configured: String): List<String> {
        val origins = configured.split(',').map(String::trim)
        require(origins.isNotEmpty() && origins.all(String::isNotBlank)) {
            "APP_CORS_ALLOWED_ORIGINS must contain at least one explicit origin"
        }
        require(origins.distinct().size == origins.size) {
            "APP_CORS_ALLOWED_ORIGINS must not contain duplicate origins"
        }

        val normalizedOrigins = origins.map { origin ->
            val uri = runCatching { URI(origin) }.getOrNull()
            require(
                !origin.contains('*') &&
                    uri != null &&
                    uri.isAbsolute &&
                    (uri.scheme.equals("http", ignoreCase = true) ||
                        uri.scheme.equals("https", ignoreCase = true)) &&
                    !uri.host.isNullOrBlank() &&
                    uri.rawUserInfo == null &&
                    uri.rawPath.isNullOrEmpty() &&
                    uri.rawQuery == null &&
                    uri.rawFragment == null &&
                    uri.rawAuthority?.endsWith(":") != true &&
                    (uri.port == -1 || uri.port in 1..65535)
            ) {
                "APP_CORS_ALLOWED_ORIGINS must contain exact HTTP(S) origins without wildcards, paths, queries, fragments, or empty ports"
            }

            // URI schemes are case-insensitive; normalize them so browser Origin values match.
            origin.replaceRange(0, origin.indexOf("://"), uri.scheme.lowercase(Locale.ROOT))
        }
        return normalizedOrigins
    }
}
