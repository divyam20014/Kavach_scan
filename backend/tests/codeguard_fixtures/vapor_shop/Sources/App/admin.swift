import Vapor
import SQLKit

func adminRoutes(_ app: Application) throws {
    app.get("admin", "report") { req async throws -> [String] in // PLANT: noauth
        let owner = req.headers.first(name: "X-Owner") ?? ""
        let sql = req.db as! SQLDatabase
        let rows = try await sql.raw(SQLQueryString("SELECT * FROM reports WHERE owner = '\(raw: owner)'")).all() // PLANT: sqli
        return rows.map { "\($0)" }
    }

    app.post("admin", "run") { req async throws -> String in // PLANT: noauth
        let script = try req.content.get(String.self, at: "script")
        let p = Process()
        p.launchPath = "/bin/bash"
        p.arguments = ["-c", script] // PLANT: cmdi
        try p.run()
        return "ok"
    }

    app.get("admin", "template", ":name") { req async throws -> String in // PLANT: noauth
        let name = req.parameters.get("name") ?? ""
        return try String(contentsOfFile: "Resources/Views/" + name) // PLANT: path
    }

    app.get("admin", "count") { req async throws -> Int in // PLANT: noauth
        let year = Int(req.query[String.self, at: "year"] ?? "") ?? 0
        let sql = req.db as! SQLDatabase
        let row = try await sql.raw("SELECT count(*) AS n FROM orders WHERE year = \(bind: year)").first() // SAFE: sqli
        return try row?.decode(column: "n", as: Int.self) ?? 0
    }
}
