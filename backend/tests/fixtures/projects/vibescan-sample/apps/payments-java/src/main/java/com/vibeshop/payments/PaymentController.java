// VibeShop payments controller. INTENTIONALLY INSECURE TEST MATERIAL. NEVER DEPLOY.
package com.vibeshop.payments;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.URL;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Random;
import javax.crypto.Cipher;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;

@RestController
@CrossOrigin("*")
public class PaymentController {

    private static final String DB_URL = "jdbc:mysql://db:3306/payments";
    private static final String DB_PASSWORD = "FAKE-mysql-root-0000";

    @GetMapping("/payments/search")
    public String search(@RequestParam String customer) throws Exception {
        Connection conn = DriverManager.getConnection(DB_URL, "root", DB_PASSWORD);
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT * FROM payments WHERE customer = '" + customer + "'");
        StringBuilder sb = new StringBuilder();
        while (rs.next()) {
            sb.append(rs.getString("id"));
        }
        return sb.toString();
    }

    @PostMapping("/payments/receipt")
    public String receipt(@RequestParam String orderId) throws Exception {
        Process p = Runtime.getRuntime().exec("/usr/bin/receipt-gen " + orderId);
        return "queued " + p.pid();
    }

    @PostMapping("/payments/restore")
    public Object restore(@RequestBody byte[] body) throws Exception {
        ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(body));
        return in.readObject();
    }

    @PostMapping("/payments/statement")
    public String statement(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = dbf.newDocumentBuilder();
        InputStream xml = request.getInputStream();
        Document doc = builder.parse(xml);
        return doc.getDocumentElement().getNodeName();
    }

    @GetMapping("/payments/card-fingerprint")
    public String fingerprint(@RequestParam String pan) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(pan.getBytes());
        StringBuilder hex = new StringBuilder();
        for (byte b : digest) {
            hex.append(Integer.toHexString(b & 0xff));
        }
        return hex.toString();
    }

    @GetMapping("/payments/encrypt")
    public byte[] encrypt(@RequestParam String data) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        return cipher.doFinal(data.getBytes());
    }

    @GetMapping("/payments/session")
    public void session(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String token = Long.toString(new Random().nextLong());
        Cookie cookie = new Cookie("pay_session", token);
        cookie.setSecure(false);
        response.addCookie(cookie);
        response.getWriter().write("<p>Hello " + request.getParameter("name") + "</p>");
    }

    @GetMapping("/payments/proxy")
    public String proxy(@RequestParam String url) throws Exception {
        InputStream in = new URL(url).openConnection().getInputStream();
        return new String(in.readAllBytes());
    }
}
