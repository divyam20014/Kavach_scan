import Vapor
import JWT

public func configure(_ app: Application) throws {
    let cors = CORSMiddleware(configuration: .init(allowedOrigin: .all, allowedMethods: [.GET, .POST], allowedHeaders: [.authorization])) // PLANT: cors
    app.middleware.use(cors)
    app.jwt.signers.use(.hs256(key: "my-signing-key-123")) // PLANT: secret
    try routes(app)
}
