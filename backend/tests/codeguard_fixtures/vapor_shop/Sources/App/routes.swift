import Vapor
import Fluent
import FluentSQL

let signingKey = "hunter2-signing-key-for-jwt" // PLANT: secret

final class User: Model, Content {
    static let schema = "users"
    @ID var id: UUID?
    @Field(key: "name") var name: String
    @Field(key: "email") var email: String
    @Field(key: "is_admin") var isAdmin: Bool
    @Field(key: "role") var role: String
    init() {}
}

func routes(_ app: Application) throws {
    let protected = app.grouped(UserAuthenticator()).grouped(User.guardMiddleware())

    protected.get("orders", ":id") { req async throws -> String in
        guard let id = req.parameters.get("id", as: Int.self) else { throw Abort(.badRequest) } // SAFE: sqli
        return try await Order.find(id, on: req.db)?.title ?? ""
    }

    app.get("users", "search") { req async throws -> [User] in // PLANT: noauth
        let name = req.query[String.self, at: "name"] ?? ""
        let sql = req.db as! SQLDatabase
        return try await sql.raw("SELECT * FROM users WHERE name = '\(unsafeRaw: name)'").all(decoding: User.self) // PLANT: sqli
    }

    app.post("admin", "backup") { req async throws -> String in // PLANT: noauth
        let target: String = try req.content.get(at: "target")
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/sh")
        task.arguments = ["-c", "tar czf /backups/out.tgz " + target] // PLANT: cmdi
        try task.run()
        return "started"
    }

    app.get("files", ":name") { req async throws -> Response in
        let name = req.parameters.get("name") ?? ""
        return req.fileio.streamFile(at: "Public/uploads/" + name) // PLANT: path
    }

    app.get("proxy") { req async throws -> String in
        let url = req.query[String.self, at: "url"] ?? ""
        let response = try await req.client.get(URI(string: url)) // PLANT: ssrf
        return response.body?.getString(at: 0, length: 1024) ?? ""
    }

    app.get("go") { req -> Response in
        let next = req.query[String.self, at: "next"] ?? "/"
        return req.redirect(to: next) // PLANT: redirect
    }

    app.get("hello") { req -> Response in
        let who = req.query[String.self, at: "who"] ?? ""
        var headers = HTTPHeaders()
        headers.contentType = .html
        return Response(status: .ok, headers: headers, body: .init(string: "<h1>Hello \(who)</h1>")) // PLANT: xss
    }

    protected.put("users", ":id") { req async throws -> User in
        let incoming = try req.content.decode(User.self) // PLANT: mass
        try await incoming.save(on: req.db)
        return incoming
    }
}
