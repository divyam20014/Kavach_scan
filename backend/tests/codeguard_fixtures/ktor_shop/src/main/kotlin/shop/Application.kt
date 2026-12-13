package shop

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.io.File
import java.io.ObjectInputStream
import java.net.URL
import java.sql.DriverManager

val db = DriverManager.getConnection("jdbc:postgresql://localhost/shop")
const val JWT_SECRET = "s3cr3t-signing-key-do-not-share" // PLANT: secret

data class Profile(val name: String, val email: String, val isAdmin: Boolean = false, val role: String = "user")

fun Application.module() {
    routing {
        authenticate("jwt") {
            get("/orders/{id}") {
                val id = call.parameters["id"]!!.toInt() // SAFE: sqli
                val st = db.prepareStatement("SELECT * FROM orders WHERE id = ?") // SAFE: sqli
                st.setInt(1, id)
                call.respondText(st.executeQuery().toString())
            }
        }

        get("/users/search") { // PLANT: noauth
            val name = call.request.queryParameters["name"]
            val rs = db.createStatement().executeQuery("SELECT * FROM users WHERE name = '$name'") // PLANT: sqli
            call.respondText(rs.toString())
        }

        post("/admin/export") { // PLANT: noauth
            val table = call.receiveParameters()["table"]
            val p = ProcessBuilder("sh", "-c", "pg_dump -t $table shop").start() // PLANT: cmdi
            call.respondText(p.inputStream.bufferedReader().readText())
        }

        get("/files/{name}") {
            val f = File("uploads/" + call.parameters["name"]) // PLANT: path
            call.respondFile(f)
        }

        get("/files/safe/{name}") {
            val f = File("uploads", File(call.parameters["name"]!!).name) // SAFE: path
            call.respondFile(f)
        }

        get("/proxy") {
            val body = URL(call.request.queryParameters["url"]).readText() // PLANT: ssrf
            call.respondText(body)
        }

        get("/go") {
            call.respondRedirect(call.request.queryParameters["next"]!!) // PLANT: redirect
        }

        get("/go/safe") {
            val next = call.request.queryParameters["next"]
            val target = if (next == "/home" || next == "/orders") next else "/home" // SAFE: redirect
            call.respondRedirect(target)
        }

        get("/greet") {
            val who = call.request.queryParameters["who"]
            call.respondText("<h1>Hello $who</h1>", ContentType.Text.Html) // PLANT: xss
        }

        post("/import") {
            val stream = ObjectInputStream(call.receiveStream()) // PLANT: deser
            call.respondText(stream.readObject().toString())
        }

        authenticate("jwt") {
            put("/profile/{id}") {
                val incoming = call.receive<Profile>() // PLANT: mass
                repository.save(incoming)
                call.respond(HttpStatusCode.NoContent)
            }
        }
    }
}
