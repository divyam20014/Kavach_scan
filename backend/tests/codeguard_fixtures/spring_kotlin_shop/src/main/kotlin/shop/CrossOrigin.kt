package shop

import org.springframework.web.bind.annotation.CrossOrigin
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

@RestController
@CrossOrigin(origins = ["*"], allowCredentials = "true") // PLANT: cors
class PublicController {
    @GetMapping("/api/ping")
    fun ping() = "pong"
}
