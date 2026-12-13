package shop

import com.auth0.jwt.algorithms.Algorithm
import io.ktor.server.application.*
import io.ktor.server.plugins.cors.routing.*

fun Application.security() {
    install(CORS) {
        anyHost() // PLANT: cors
        allowCredentials = true
    }
    val algorithm = Algorithm.HMAC256("literal-signing-secret-value") // PLANT: secret
}
