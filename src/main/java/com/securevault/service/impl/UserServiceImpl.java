package com.securevault.service.impl;

import com.securevault.dto.*;
import com.securevault.entity.AuditLog;
import com.securevault.entity.User;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.JwtService;
import com.securevault.service.AsyncService;
import com.securevault.service.UserService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.time.LocalDateTime;

@Slf4j
@Service
public class UserServiceImpl implements UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AsyncService asyncService;
    private final AuditLogRepository auditLogRepository;

    public UserServiceImpl(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            AsyncService asyncService,
            AuditLogRepository auditLogRepository) {

        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.asyncService = asyncService;
        this.auditLogRepository = auditLogRepository;
    }

    @Override
    @Transactional
    public RegisterResponse register(RegisterRequest request) {

        if (userRepository.existsByEmail(request.getEmail())) {
            throw new RuntimeException("Email already exists");
        }

        User user = new User();
        user.setName(request.getName());
        user.setEmail(request.getEmail());
        user.setPasswordHash(passwordEncoder.encode(request.getPassword()));

        User saved = userRepository.save(user);

        // 3.2 Trigger Async Email Notification
        log.info("Request Thread : {}", Thread.currentThread().getName());
        asyncService.sendEmailNotification(
                saved.getEmail(),
                "Welcome to SecureVault"
        );

        return new RegisterResponse(
                saved.getId(),
                saved.getName(),
                saved.getEmail(),
                "User registered successfully"
        );
    }

    @Override
    public LoginResponse login(
            LoginRequest request,
            String ipAddress,
            String userAgent) {

        String email = request.getEmail();

        User user = userRepository.findByEmail(email)
                .orElse(null);

        // User does not exist
        if (user == null) {

            auditLogRepository.save(
                    AuditLog.builder()
                            .action("LOGIN_FAILED")
                            .entityType("USER")
                            .entityId(0L)
                            .performedBy(email)
                            .ipAddress(ipAddress)
                            .userAgent(userAgent)
                            .riskLevel("MEDIUM")
                            .build()
            );

            throw new RuntimeException("Invalid email or password");
        }

        // Password verification failed
        if (!passwordEncoder.matches(
                request.getPassword(),
                user.getPasswordHash())) {

            LocalDateTime lastHour =
                    LocalDateTime.now().minusHours(1);

            long failedAttempts =
                    auditLogRepository
                            .countByActionAndPerformedByAndTimestampAfter(
                                    "LOGIN_FAILED",
                                    email,
                                    lastHour
                            );

            String riskLevel;

            if (failedAttempts >= 4) {
                riskLevel = "HIGH";
            } else if (failedAttempts >= 2) {
                riskLevel = "MEDIUM";
            } else {
                riskLevel = "LOW";
            }

            auditLogRepository.save(
                    AuditLog.builder()
                            .action("LOGIN_FAILED")
                            .entityType("USER")
                            .entityId(user.getId())
                            .performedBy(email)
                            .ipAddress(ipAddress)
                            .userAgent(userAgent)
                            .riskLevel(riskLevel)
                            .build()
            );

            // Generate security alert for suspicious activity
            if (failedAttempts >= 3) {

                auditLogRepository.save(
                        AuditLog.builder()
                                .action("SECURITY_ALERT")
                                .entityType("USER")
                                .entityId(user.getId())
                                .performedBy(email)
                                .ipAddress(ipAddress)
                                .userAgent(userAgent)
                                .riskLevel("HIGH")
                                .build()
                );
            }

            throw new RuntimeException("Invalid email or password");
        }

        // Successful login / new device detection
        boolean knownDevice =
                auditLogRepository.existsByPerformedByAndUserAgentAndActionIn(
                        email,
                        userAgent,
                        java.util.List.of(
                                "LOGIN_SUCCESS",
                                "NEW_DEVICE_LOGIN"
                        )
                );

        String riskLevel = knownDevice ? "LOW" : "MEDIUM";

        String action = knownDevice
                ? "LOGIN_SUCCESS"
                : "NEW_DEVICE_LOGIN";

        auditLogRepository.save(
                AuditLog.builder()
                        .action(action)
                        .entityType("USER")
                        .entityId(user.getId())
                        .performedBy(email)
                        .ipAddress(ipAddress)
                        .userAgent(userAgent)
                        .riskLevel(riskLevel)
                        .build()
        );

        String token = jwtService.generateToken(email);

        return new LoginResponse(
                token,
                "Login successful"
        );
    }

    @Override
    @Cacheable(value = "userProfiles", key = "#email")
    public UserProfileResponse getProfile(String email) {

        User user = userRepository.findByEmail(email)
                .orElseThrow(() ->
                        new RuntimeException("User not found"));

        return new UserProfileResponse(
                user.getId(),
                user.getName(),
                user.getEmail()
        );
    }
    @Override
    public void logout(String email, String ipAddress, String userAgent) {

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found"));

        auditLogRepository.save(
                AuditLog.builder()
                        .action("LOGOUT")
                        .entityType("USER")
                        .entityId(user.getId())
                        .performedBy(email)
                        .ipAddress(ipAddress)
                        .userAgent(userAgent)
                        .riskLevel("LOW")
                        .build()
        );
    }
}