package shop

import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.*
import java.io.File

@RestController
@RequestMapping("/admin")
class AdminController(private val jdbc: JdbcTemplate) {

    @DeleteMapping("/users/{id}")
    fun deleteUser(@PathVariable id: String) { // PLANT: noauth
        jdbc.update("DELETE FROM users WHERE id = $id") // PLANT: sqli
    }

    @PostMapping("/eval")
    fun eval(@RequestBody expr: String): Any? { // PLANT: noauth
        return SpelExpressionParser().parseExpression(expr).getValue() // PLANT: rce
    }

    @PostMapping("/shell")
    fun shell(@RequestParam cmd: String): String { // PLANT: noauth
        val p = ProcessBuilder(listOf("sh", "-c", cmd)).start() // PLANT: cmdi
        return p.inputStream.bufferedReader().readText()
    }

    @GetMapping("/log")
    fun log(@RequestHeader("X-Log") name: String): String { // PLANT: noauth
        return File("/var/log/$name").readText() // PLANT: path
    }

    @GetMapping("/count")
    fun count(@RequestParam year: Int): Int? { // PLANT: noauth
        return jdbc.queryForObject("SELECT count(*) FROM orders WHERE year = $year", Int::class.java) // SAFE: sqli
    }
}
