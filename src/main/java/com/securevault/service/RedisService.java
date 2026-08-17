package com.securevault.service;

public interface RedisService {

    void revokeToken(String jti, long expirationMillis);

    boolean isTokenRevoked(String jti);

    void revokeAllUserTokens(String email, long ttlMillis);

    boolean isUserTokenRevoked(String email, long tokenIssuedAt);
}