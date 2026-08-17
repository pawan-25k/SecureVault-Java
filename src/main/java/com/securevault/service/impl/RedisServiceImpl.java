package com.securevault.service.impl;

import com.securevault.service.RedisService;
import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
public class RedisServiceImpl implements RedisService {

    private static final String PREFIX = "revoked:jwt:";
    private static final String USER_REVOKED_PREFIX =
            "revoked:user:";

    private final StringRedisTemplate redisTemplate;

    @Override
    public void revokeToken(
            String jti,
            long expirationMillis) {

        if (jti == null || expirationMillis <= 0) {
            return;
        }

        redisTemplate.opsForValue().set(
                PREFIX + jti,
                "revoked",
                expirationMillis,
                TimeUnit.MILLISECONDS
        );
    }

    @Override
    public boolean isTokenRevoked(String jti) {

        if (jti == null) {
            return false;
        }

        return Boolean.TRUE.equals(
                redisTemplate.hasKey(PREFIX + jti)
        );
    }
    @Override
    public void revokeAllUserTokens(
            String email,
            long ttlMillis) {

        redisTemplate.opsForValue().set(
                USER_REVOKED_PREFIX + email,
                String.valueOf(System.currentTimeMillis()),
                ttlMillis,
                TimeUnit.MILLISECONDS
        );
    }
    @Override
    public boolean isUserTokenRevoked(
            String email,
            long tokenIssuedAt) {

        String revokedAt =
                redisTemplate.opsForValue().get(
                        USER_REVOKED_PREFIX + email
                );

        if (revokedAt == null) {
            return false;
        }

        return tokenIssuedAt <= Long.parseLong(revokedAt);
    }
}