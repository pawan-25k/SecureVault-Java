package com.securevault.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

@Service
public class AESService {

    @Value("${aes.secret}")
    private String secret;

    private SecretKeySpec getKey() {
        return new SecretKeySpec(secret.getBytes(), "AES");
    }

    public String encrypt(String value) {
        try {
            Cipher cipher = Cipher.getInstance("AES");
            cipher.init(Cipher.ENCRYPT_MODE, getKey());

            return Base64.getEncoder()
                    .encodeToString(cipher.doFinal(value.getBytes()));

        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public String decrypt(String encrypted) {
        try {
            Cipher cipher = Cipher.getInstance("AES");
            cipher.init(Cipher.DECRYPT_MODE, getKey());

            return new String(cipher.doFinal(
                    Base64.getDecoder().decode(encrypted)));

        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}