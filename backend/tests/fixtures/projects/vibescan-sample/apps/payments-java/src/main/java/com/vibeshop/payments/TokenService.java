// JWT helpers. INTENTIONALLY INSECURE TEST MATERIAL.
package com.vibeshop.payments;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;

import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;

public class TokenService {

    public String issue(String userId) {
        Algorithm algorithm = Algorithm.HMAC256("FAKEjavaJwtSecretDoNotUse0000VibeScan");
        return JWT.create().withIssuer("vibeshop").withSubject(userId).sign(algorithm);
    }

    public String issueUnsigned(String userId) {
        return JWT.create().withSubject(userId).sign(Algorithm.none());
    }

    public String whoAmI(String token) {
        DecodedJWT jwt = JWT.decode(token);
        return jwt.getSubject();
    }

    public static class TrustEverything implements X509TrustManager {
        public void checkClientTrusted(X509Certificate[] chain, String authType) {}
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}
        public X509Certificate[] getAcceptedIssuers() { return null; }
    }
}
