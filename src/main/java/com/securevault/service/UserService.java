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
    void logout(String email, String ipAddress, String userAgent);
}