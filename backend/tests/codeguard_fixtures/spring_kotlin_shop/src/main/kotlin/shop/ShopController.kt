package shop

import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.*
import org.springframework.web.client.RestTemplate
import org.springframework.web.servlet.view.RedirectView
import javax.xml.parsers.DocumentBuilderFactory
import java.io.File

data class Account(val username: String, val password: String, val role: String = "USER", val isAdmin: Boolean = false)

@RestController
@RequestMapping("/api")
class ShopController(private val jdbc: JdbcTemplate, private val rest: RestTemplate, private val accounts: AccountRepository) {

    @GetMapping("/search")
    fun search(@RequestParam q: String): List<Map<String, Any>> {
        return jdbc.queryForList("SELECT * FROM products WHERE name LIKE '%" + q + "%'") // PLANT: sqli
    }

    @GetMapping("/search/safe")
    fun searchSafe(@RequestParam q: String): List<Map<String, Any>> {
        return jdbc.queryForList("SELECT * FROM products WHERE name LIKE ?", "%$q%") // SAFE: sqli
    }

    @PostMapping("/accounts")
    fun create(@RequestBody account: Account): Account { // PLANT: mass
        return accounts.save(account)
    }

    @GetMapping("/orders/{id}")
    fun order(@PathVariable id: Long): Order { // PLANT: idor
        return orders.findById(id).get()
    }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/admin/orders/{id}")
    fun delete(@PathVariable id: Long) { // SAFE: noauth
        orders.deleteById(id)
    }

    @PostMapping("/tools/ping")
    fun ping(@RequestParam host: String): String {
        val p = Runtime.getRuntime().exec("ping -c 1 " + host) // PLANT: cmdi
        return p.inputStream.bufferedReader().readText()
    }

    @GetMapping("/fetch")
    fun fetch(@RequestParam url: String): String? {
        return rest.getForObject(url, String::class.java) // PLANT: ssrf
    }

    @GetMapping("/leave")
    fun leave(@RequestParam next: String): RedirectView {
        return RedirectView(next) // PLANT: redirect
    }

    @GetMapping("/download")
    fun download(@RequestParam name: String): ByteArray {
        return File("/srv/files/" + name).readBytes() // PLANT: path
    }

    @PostMapping("/feeds", consumes = ["application/xml"])
    fun feed(@RequestBody xml: String): String {
        val builder = DocumentBuilderFactory.newInstance().newDocumentBuilder()
        val doc = builder.parse(xml.byteInputStream()) // PLANT: xxe
        return doc.documentElement.nodeName
    }
}
