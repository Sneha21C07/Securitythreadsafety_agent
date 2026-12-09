package demo;

import java.io.File;
import java.net.URL;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.Statement;
import javax.naming.Context;
import javax.naming.directory.DirContext;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPath;
import org.apache.commons.io.FilenameUtils;
import org.slf4j.Logger;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.HtmlUtils;

@RestController
public class OwaspController {
    private RestTemplate restTemplate;
    private Connection connection;
    private Logger log;
    private Context jndi;
    private DirContext ldap;
    private XPath xpath;

    @GetMapping("/proxy")
    public String proxy(@RequestParam String target) throws Exception {
        // ruleid: java-ssrf-tainted-url
        return restTemplate.getForObject(target, String.class);
    }

    @GetMapping("/fixed-proxy")
    public String fixedProxy(@RequestParam String id) throws Exception {
        // ok: java-ssrf-tainted-url
        return restTemplate.getForObject("https://api.internal/items", String.class);
    }

    @GetMapping("/url")
    public Object url(@RequestParam("u") String target) throws Exception {
        // ruleid: java-ssrf-tainted-url
        return new URL(target).openStream();
    }

    @GetMapping("/file")
    public Object file(@RequestParam String name) {
        // ruleid: java-path-traversal-tainted-file
        return new File("/data/" + name);
    }

    @GetMapping("/file-safe")
    public Object fileSafe(@RequestParam String name) {
        String clean = FilenameUtils.getName(name);
        // ok: java-path-traversal-tainted-file
        return new File("/data", clean);
    }

    @GetMapping("/path")
    public Object path(HttpServletRequest request) {
        String name = request.getParameter("name");
        // ruleid: java-path-traversal-tainted-file
        return Paths.get("/data", name);
    }

    @GetMapping("/redirect")
    public void redirect(@RequestParam String next, HttpServletResponse response) throws Exception {
        // ruleid: java-open-redirect-tainted
        response.sendRedirect(next);
    }

    @GetMapping("/redirect-view")
    public String redirectView(@RequestParam String next) {
        // ruleid: java-open-redirect-tainted
        return "redirect:" + next;
    }

    @GetMapping("/redirect-home")
    public String redirectHome(@RequestParam String next) {
        // ok: java-open-redirect-tainted
        return "redirect:/home";
    }

    @PostMapping("/run")
    public void run(@RequestBody String command) throws Exception {
        // ruleid: java-command-injection-tainted
        Runtime.getRuntime().exec(command);
    }

    @PostMapping("/run-fixed")
    public void runFixed(@RequestBody String command) throws Exception {
        // ok: java-command-injection-tainted
        new ProcessBuilder("ls", "-la").start();
    }

    @GetMapping("/users")
    public void users(@RequestParam String name) throws Exception {
        Statement statement = connection.createStatement();
        // ruleid: java-sql-injection-tainted
        statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    @GetMapping("/users-safe")
    public void usersSafe(@RequestParam String name) throws Exception {
        // ok: java-sql-injection-tainted
        connection.prepareStatement("SELECT * FROM users WHERE name = ?").setString(1, name);
    }

    @GetMapping("/ldap")
    public Object ldapSearch(@RequestParam String user) throws Exception {
        // ruleid: java-ldap-injection-tainted
        return ldap.search("ou=people", "(uid=" + user + ")", null);
    }

    @GetMapping("/xpath")
    public Object xpathQuery(@RequestParam String user) throws Exception {
        // ruleid: java-xpath-injection-tainted
        return xpath.compile("//user[@name='" + user + "']");
    }

    @GetMapping("/spel")
    public Object spel(@RequestParam String expression) {
        SpelExpressionParser parser = new SpelExpressionParser();
        // ruleid: java-spel-injection-tainted
        return parser.parseExpression(expression).getValue();
    }

    @GetMapping("/jndi")
    public Object jndiLookup(@RequestParam String name) throws Exception {
        // ruleid: java-jndi-injection-tainted
        return jndi.lookup(name);
    }

    @GetMapping("/echo")
    public void echo(@RequestParam String text, HttpServletResponse response) throws Exception {
        // ruleid: java-xss-servlet-writer-tainted
        response.getWriter().write(text);
        // ok: java-xss-servlet-writer-tainted
        response.getWriter().write(HtmlUtils.htmlEscape(text));
    }

    @GetMapping("/log")
    public void logIt(@RequestParam String user) {
        // ruleid: java-log-injection-tainted
        log.info("login for " + user);
    }

    public Object parse() throws Exception {
        // ruleid: java-xxe-documentbuilderfactory
        DocumentBuilderFactory unsafe = DocumentBuilderFactory.newInstance();
        // ok: java-xxe-documentbuilderfactory
        DocumentBuilderFactory safe = DocumentBuilderFactory.newInstance();
        safe.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return safe;
    }

    public void cookies(HttpServletResponse response) {
        // ruleid: java-cookie-missing-secure-flag, java-cookie-missing-httponly-flag
        Cookie weak = new Cookie("session", "x");
        response.addCookie(weak);
        // ok: java-cookie-missing-secure-flag, java-cookie-missing-httponly-flag
        Cookie strong = new Cookie("session", "y");
        strong.setSecure(true);
        strong.setHttpOnly(true);
        response.addCookie(strong);
    }
}
