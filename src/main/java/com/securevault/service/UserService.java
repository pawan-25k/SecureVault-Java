package com.securevault.service;

import com.securevault.dto.*;

public interface UserService {

    RegisterResponse register(RegisterRequest request);

    LoginResponse login(
            LoginRequest request,
            String ipAddress,
            String userAgent
    );

    UserProfileResponse getProfile(String email);

    void logout(
            String email,
            String ipAddress,
            String userAgent,
            String token
    );

    MfaSetupResponse setupMfa(String email);

    void enableMfa(
            String email,
            String code,
            String ipAddress,
            String userAgent
    );

    void disableMfa(
            String email,
            String code,
            String ipAddress,
            String userAgent
    );

    String requestPasswordReset(
            String email,
            String ipAddress,
            String userAgent
    );

    void resetPassword(
            String token,
            String newPassword,
            String ipAddress,
            String userAgent
    );
}