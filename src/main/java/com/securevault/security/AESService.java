package com.securevault.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

@Service
public class AESService {

    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";

    private static final int KEY_SIZE_BYTES = 32; // AES-256
    private static final int IV_SIZE_BYTES = 12;
    private static final int TAG_LENGTH_BITS = 128;

    private static final String PREFIX = "v2:";

    private final SecureRandom secureRandom = new SecureRandom();

    @Value("${aes.secret}")
    private String secret;

    private SecretKeySpec getKey() {

        byte[] keyBytes = secret.getBytes(StandardCharsets.UTF_8);

        if (keyBytes.length != KEY_SIZE_BYTES) {
            throw new IllegalStateException(
                    "AES key must be exactly 32 bytes for AES-256"
            );
        }

        return new SecretKeySpec(keyBytes, ALGORITHM);
    }

    public String encrypt(String value) {

        if (value == null) {
            return null;
        }

        try {
            byte[] iv = new byte[IV_SIZE_BYTES];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);

            GCMParameterSpec gcmSpec =
                    new GCMParameterSpec(TAG_LENGTH_BITS, iv);

            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    getKey(),
                    gcmSpec
            );

            byte[] encrypted =
                    cipher.doFinal(
                            value.getBytes(StandardCharsets.UTF_8)
                    );

            byte[] combined =
                    new byte[iv.length + encrypted.length];

            System.arraycopy(
                    iv,
                    0,
                    combined,
                    0,
                    iv.length
            );

            System.arraycopy(
                    encrypted,
                    0,
                    combined,
                    iv.length,
                    encrypted.length
            );

            return PREFIX +
                    Base64.getEncoder()
                            .encodeToString(combined);

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Failed to encrypt data",
                    e
            );
        }
    }

    public String decrypt(String encryptedValue) {

        if (encryptedValue == null) {
            return null;
        }

        try {

            /*
             * New AES-256-GCM format
             */
            if (encryptedValue.startsWith(PREFIX)) {

                String encoded =
                        encryptedValue.substring(PREFIX.length());

                byte[] combined =
                        Base64.getDecoder().decode(encoded);

                if (combined.length <= IV_SIZE_BYTES) {
                    throw new IllegalArgumentException(
                            "Invalid encrypted data"
                    );
                }

                byte[] iv =
                        new byte[IV_SIZE_BYTES];

                byte[] encrypted =
                        new byte[
                                combined.length - IV_SIZE_BYTES
                                ];

                System.arraycopy(
                        combined,
                        0,
                        iv,
                        0,
                        IV_SIZE_BYTES
                );

                System.arraycopy(
                        combined,
                        IV_SIZE_BYTES,
                        encrypted,
                        0,
                        encrypted.length
                );

                Cipher cipher =
                        Cipher.getInstance(TRANSFORMATION);

                GCMParameterSpec gcmSpec =
                        new GCMParameterSpec(
                                TAG_LENGTH_BITS,
                                iv
                        );

                cipher.init(
                        Cipher.DECRYPT_MODE,
                        getKey(),
                        gcmSpec
                );

                byte[] decrypted =
                        cipher.doFinal(encrypted);

                return new String(
                        decrypted,
                        StandardCharsets.UTF_8
                );
            }

            /*
             * Backward compatibility:
             * decrypt credentials encrypted by
             * the old AES implementation.
             */
            return decryptLegacy(encryptedValue);

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Failed to decrypt data",
                    e
            );
        }
    }

    private String decryptLegacy(String encryptedValue) {

        try {

            Cipher cipher =
                    Cipher.getInstance("AES");

            cipher.init(
                    Cipher.DECRYPT_MODE,
                    getKey()
            );

            byte[] decrypted =
                    cipher.doFinal(
                            Base64.getDecoder()
                                    .decode(encryptedValue)
                    );

            return new String(
                    decrypted,
                    StandardCharsets.UTF_8
            );

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Failed to decrypt legacy encrypted data",
                    e
            );
        }
    }
}