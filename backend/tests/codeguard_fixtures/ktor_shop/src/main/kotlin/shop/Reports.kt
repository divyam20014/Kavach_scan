package shop

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import org.jetbrains.exposed.sql.transactions.transaction
import java.io.File

fun Application.reports() {
    routing {
        get("/reports/by-owner") { // PLANT: noauth
            val owner = call.request.header("X-Owner")
            val rows = transaction { exec("SELECT * FROM reports WHERE owner = '$owner'") { it.toString() } } // PLANT: sqli
            call.respondText(rows.toString())
        }

        post("/reports/run") { // PLANT: noauth
            val script = call.receiveText()
            Runtime.getRuntime().exec(arrayOf("bash", "-c", script)) // PLANT: cmdi
            call.respondText("queued")
        }

        get("/reports/template/{name}") { // PLANT: noauth
            val template = File("templates/${call.parameters["name"]}.html").readText() // PLANT: path
            call.respondText(template)
        }

        get("/reports/count/{year}") { // PLANT: noauth
            val year = call.parameters["year"]?.toIntOrNull() ?: 2024 // SAFE: sqli
            call.respondText(transaction { exec("SELECT count(*) FROM reports WHERE year = $year") { it.getInt(1) } }.toString()) // SAFE: sqli
        }
    }
}
