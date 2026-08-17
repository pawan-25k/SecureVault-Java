package com.securevault.service.impl;

import com.securevault.dto.*;
import com.securevault.entity.AuditLog;
import com.securevault.entity.PasswordResetToken;
import com.securevault.entity.User;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.PasswordResetTokenRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.JwtService;
import com.securevault.service.AsyncService;
import com.securevault.service.RedisService;
import com.securevault.service.UserService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.DefaultCodeVerifier;
import dev.samstevens.totp.secret.DefaultSecretGenerator;
import dev.samstevens.totp.secret.SecretGenerator;
import dev.samstevens.totp.time.SystemTimeProvider;
import org.springframework.util.StringUtils;
import java.util.Date;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import java.util.HexFormat;


@Slf4j
@Service
public class UserServiceImpl implements UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AsyncService asyncService;
    private final AuditLogRepository auditLogRepository;
    private final RedisService redisService;
    private final SecureRandom secureRandom = new SecureRandom();
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private String hashToken(String token) {

        try {
            MessageDigest digest =
                    MessageDigest.getInstance("SHA-256");

            byte[] hash =
                    digest.digest(
                            token.getBytes(StandardCharsets.UTF_8)
                    );

            return HexFormat.of().formatHex(hash);

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to hash reset token",
                    e
            );
        }
    }

    public UserServiceImpl(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            AsyncService asyncService,
            AuditLogRepository auditLogRepository,
            RedisService redisService,
            PasswordResetTokenRepository passwordResetTokenRepository) {

        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.asyncService = asyncService;
        this.auditLogRepository = auditLogRepository;
        this.redisService = redisService;
        this.passwordResetTokenRepository =
                passwordResetTokenRepository;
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
        if (user.isMfaEnabled()) {

            if (!StringUtils.hasText(request.getMfaCode())) {

                return new LoginResponse(
                        null,
                        "MFA verification required",
                        true
                );
            }

            DefaultCodeVerifier verifier =
                    new DefaultCodeVerifier(
                            new DefaultCodeGenerator(),
                            new SystemTimeProvider()
                    );

            if (!verifier.isValidCode(
                    user.getMfaSecret(),
                    request.getMfaCode())) {

                auditLogRepository.save(
                        AuditLog.builder()
                                .action("MFA_FAILED")
                                .entityType("USER")
                                .entityId(user.getId())
                                .performedBy(email)
                                .ipAddress(ipAddress)
                                .userAgent(userAgent)
                                .riskLevel("HIGH")
                                .build()
                );

                throw new RuntimeException("Invalid MFA code");
            }

            auditLogRepository.save(
                    AuditLog.builder()
                            .action("MFA_SUCCESS")
                            .entityType("USER")
                            .entityId(user.getId())
                            .performedBy(email)
                            .ipAddress(ipAddress)
                            .userAgent(userAgent)
                            .riskLevel("LOW")
                            .build()
            );
        }

        String token = jwtService.generateToken(email);

        return new LoginResponse(
                token,
                "Login successful",
                false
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
    public void logout(
            String email,
            String ipAddress,
            String userAgent,
            String token) {

        User user = userRepository.findByEmail(email)
                .orElseThrow(
                        () -> new RuntimeException(
                                "User not found"
                        )
                );

        if (token != null) {

            String jti =
                    jwtService.extractJti(token);

            Date expiration =
                    jwtService.extractExpiration(token);

            long remainingMillis =
                    expiration.getTime()
                            - System.currentTimeMillis();

            if (remainingMillis > 0) {

                redisService.revokeToken(
                        jti,
                        remainingMillis
                );
            }
        }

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
    @Override
    @Transactional
    public MfaSetupResponse setupMfa(String email) {

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found"));

        SecretGenerator secretGenerator = new DefaultSecretGenerator();
        String secret = secretGenerator.generate();

        user.setMfaSecret(secret);
        user.setMfaEnabled(false);

        userRepository.save(user);

        String encodedEmail =
                URLEncoder.encode(email, StandardCharsets.UTF_8);

        String otpauthUri =
                "otpauth://totp/SecureVault:"
                        + encodedEmail
                        + "?secret="
                        + secret
                        + "&issuer=SecureVault"
                        + "&algorithm=SHA1"
                        + "&digits=6"
                        + "&period=30";

        return new MfaSetupResponse(
                secret,
                otpauthUri,
                "MFA setup generated. Verify the code to enable MFA."
        );
    }
    @Override
    @Transactional
    public void enableMfa(
            String email,
            String code,
            String ipAddress,
            String userAgent) {

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found"));

        if (!StringUtils.hasText(user.getMfaSecret())) {
            throw new RuntimeException("MFA setup has not been initialized");
        }

        if (user.isMfaEnabled()) {
            throw new RuntimeException("MFA is already enabled");
        }

        DefaultCodeVerifier verifier =
                new DefaultCodeVerifier(
                        new DefaultCodeGenerator(),
                        new SystemTimeProvider()
                );

        if (!verifier.isValidCode(user.getMfaSecret(), code)) {

            auditLogRepository.save(
                    AuditLog.builder()
                            .action("MFA_FAILED")
                            .entityType("USER")
                            .entityId(user.getId())
                            .performedBy(email)
                            .ipAddress(ipAddress)
                            .userAgent(userAgent)
                            .riskLevel("HIGH")
                            .build()
            );

            throw new RuntimeException("Invalid MFA code");
        }

        user.setMfaEnabled(true);
        userRepository.save(user);

        auditLogRepository.save(
                AuditLog.builder()
                        .action("MFA_ENABLED")
                        .entityType("USER")
                        .entityId(user.getId())
                        .performedBy(email)
                        .ipAddress(ipAddress)
                        .userAgent(userAgent)
                        .riskLevel("LOW")
                        .build()
        );
    }
    @Override
    @Transactional
    public void disableMfa(
            String email,
            String code,
            String ipAddress,
            String userAgent) {

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found"));

        if (!user.isMfaEnabled() || !StringUtils.hasText(user.getMfaSecret())) {
            throw new RuntimeException("MFA is not enabled");
        }

        DefaultCodeVerifier verifier =
                new DefaultCodeVerifier(
                        new DefaultCodeGenerator(),
                        new SystemTimeProvider()
                );

        if (!verifier.isValidCode(user.getMfaSecret(), code)) {

            auditLogRepository.save(
                    AuditLog.builder()
                            .action("MFA_FAILED")
                            .entityType("USER")
                            .entityId(user.getId())
                            .performedBy(email)
                            .ipAddress(ipAddress)
                            .userAgent(userAgent)
                            .riskLevel("HIGH")
                            .build()
            );

            throw new RuntimeException("Invalid MFA code");
        }

        user.setMfaEnabled(false);
        user.setMfaSecret(null);

        userRepository.save(user);

        auditLogRepository.save(
                AuditLog.builder()
                        .action("MFA_DISABLED")
                        .entityType("USER")
                        .entityId(user.getId())
                        .performedBy(email)
                        .ipAddress(ipAddress)
                        .userAgent(userAgent)
                        .riskLevel("MEDIUM")
                        .build()
        );
    }

    @Override
    @Transactional
    public String requestPasswordReset(
            String email,
            String ipAddress,
            String userAgent) {

        User user = userRepository.findByEmail(email).orElse(null);

        // Do not reveal whether the account exists
        if (user == null) {
            return "If the account exists, a password reset request has been created";
        }

        // Invalidate previous unused tokens
        passwordResetTokenRepository
                .findAll()
                .stream()
                .filter(token ->
                        token.getUser().getId().equals(user.getId())
                                && !token.isUsed())
                .forEach(token -> {
                    token.setUsed(true);
                    passwordResetTokenRepository.save(token);
                });

        SecureRandom secureRandom = new SecureRandom();

        byte[] tokenBytes = new byte[32];
        secureRandom.nextBytes(tokenBytes);

        String rawToken =
                HexFormat.of().formatHex(tokenBytes);

        String tokenHash = hashToken(rawToken);

        PasswordResetToken resetToken =
                PasswordResetToken.builder()
                        .tokenHash(tokenHash)
                        .user(user)
                        .expiresAt(
                                LocalDateTime.now().plusMinutes(15)
                        )
                        .used(false)
                        .build();

        passwordResetTokenRepository.save(resetToken);

        auditLogRepository.save(
                AuditLog.builder()
                        .action("PASSWORD_RESET_REQUEST")
                        .entityType("USER")
                        .entityId(user.getId())
                        .performedBy(email)
                        .ipAddress(ipAddress)
                        .userAgent(userAgent)
                        .riskLevel("LOW")
                        .build()
        );

        // Development/testing only.
        // In production this token should be delivered through
        // a verified password-recovery channel.
        log.info("PASSWORD RESET TOKEN for {}: {}", email, rawToken);

        return rawToken;
    }

    @Override
    @Transactional
    public void resetPassword(
            String token,
            String newPassword,
            String ipAddress,
            String userAgent) {

        String tokenHash = hashToken(token);

        PasswordResetToken resetToken =
                passwordResetTokenRepository
                        .findByTokenHashAndUsedFalse(tokenHash)
                        .orElseThrow(() ->
                                new RuntimeException(
                                        "Invalid or expired reset token"
                                ));

        if (resetToken.getExpiresAt()
                .isBefore(LocalDateTime.now())) {

            resetToken.setUsed(true);
            passwordResetTokenRepository.save(resetToken);

            throw new RuntimeException(
                    "Invalid or expired reset token"
            );
        }

        User user = resetToken.getUser();

        if (passwordEncoder.matches(
                newPassword,
                user.getPasswordHash())) {

            throw new RuntimeException(
                    "New password must be different from the current password"
            );
        }

        user.setPasswordHash(
                passwordEncoder.encode(newPassword)
        );

        userRepository.save(user);
        redisService.revokeAllUserTokens(
                user.getEmail(),
                jwtService.getExpirationMillis()
        );

        // Token can never be reused
        resetToken.setUsed(true);
        passwordResetTokenRepository.save(resetToken);

        auditLogRepository.save(
                AuditLog.builder()
                        .action("PASSWORD_RESET_SUCCESS")
                        .entityType("USER")
                        .entityId(user.getId())
                        .performedBy(user.getEmail())
                        .ipAddress(ipAddress)
                        .userAgent(userAgent)
                        .riskLevel("MEDIUM")
                        .build()
        );
    }
}