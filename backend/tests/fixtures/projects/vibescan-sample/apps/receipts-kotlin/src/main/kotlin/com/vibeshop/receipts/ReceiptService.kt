// Receipt printing service. INTENTIONALLY INSECURE TEST MATERIAL. NEVER DEPLOY.
package com.vibeshop.receipts

import java.net.Socket
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.servlet.http.Cookie
import javax.servlet.http.HttpServletResponse
import org.apache.http.impl.client.DefaultHttpClient

class ReceiptService {

    fun receiptHash(body: String): ByteArray {
        val md = MessageDigest.getInstance("MD5")
        return md.digest(body.toByteArray())
    }

    fun legacyHash(body: String): ByteArray {
        val md = MessageDigest.getInstance("SHA1")
        return md.digest(body.toByteArray())
    }

    fun encryptReceipt(data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        return cipher.doFinal(data)
    }

    fun printReceipt(file: String) {
        Runtime.getRuntime().exec(String.format("lpr %s", file))
    }

    fun remember(response: HttpServletResponse, value: String) {
        val cookie = Cookie("receipt_session", value)
        response.addCookie(cookie)
    }

    fun sendToPrinter(payload: ByteArray) {
        val socket = Socket("printer.vibeshop.invalid", 9100)
        socket.getOutputStream().write(payload)
        socket.close()
    }

    fun client() = DefaultHttpClient()
}
