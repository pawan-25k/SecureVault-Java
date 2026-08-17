package com.securevault.controller;
import com.securevault.dto.*;
import com.securevault.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final UserService userService;

    public AuthController(UserService userService) {
        this.userService = userService;
    }

    @PostMapping("/register")
    public ResponseEntity<RegisterResponse> register(
            @Valid @RequestBody RegisterRequest request) {

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(userService.register(request));
    }
    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest) {

        String ipAddress = httpRequest.getRemoteAddr();
        String userAgent = httpRequest.getHeader("User-Agent");

        return ResponseEntity.ok(
                userService.login(request, ipAddress, userAgent)
        );
    }
    @GetMapping("/profile")
    public ResponseEntity<UserProfileResponse> getProfile(
            Authentication authentication) {

        String email = authentication.getName();

        return ResponseEntity.ok(
                userService.getProfile(email)
        );
    }
    @PostMapping("/logout")
    public ResponseEntity<String> logout(
            Authentication authentication,
            HttpServletRequest httpRequest) {

        String email = authentication.getName();

        String ipAddress =
                httpRequest.getRemoteAddr();

        String userAgent =
                httpRequest.getHeader("User-Agent");

        String authHeader =
                httpRequest.getHeader("Authorization");

        String token = null;

        if (authHeader != null
                && authHeader.startsWith("Bearer ")) {

            token = authHeader.substring(7);
        }

        userService.logout(
                email,
                ipAddress,
                userAgent,
                token
        );

        return ResponseEntity.ok(
                "Logout successful"
        );
    }
    @PostMapping("/mfa/enable")
    public ResponseEntity<String> enableMfa(
            Authentication authentication,
            @Valid @RequestBody MfaCodeRequest request,
            HttpServletRequest httpRequest) {

        String email = authentication.getName();
        String ipAddress = httpRequest.getRemoteAddr();
        String userAgent = httpRequest.getHeader("User-Agent");

        userService.enableMfa(
                email,
                request.getCode(),
                ipAddress,
                userAgent
        );

        return ResponseEntity.ok("MFA enabled successfully");
    }
    @PostMapping("/mfa/disable")
    public ResponseEntity<String> disableMfa(
            Authentication authentication,
            @Valid @RequestBody MfaCodeRequest request,
            HttpServletRequest httpRequest) {

        String email = authentication.getName();
        String ipAddress = httpRequest.getRemoteAddr();
        String userAgent = httpRequest.getHeader("User-Agent");

        userService.disableMfa(
                email,
                request.getCode(),
                ipAddress,
                userAgent
        );

        return ResponseEntity.ok("MFA disabled successfully");
    }

    @PostMapping("/forgot-password")
    public ResponseEntity<String> forgotPassword(
            @Valid @RequestBody ForgotPasswordRequest request,
            HttpServletRequest httpRequest) {

        String result = userService.requestPasswordReset(
                request.getEmail(),
                httpRequest.getRemoteAddr(),
                httpRequest.getHeader("User-Agent")
        );

        return ResponseEntity.ok(result);
    }
    @PostMapping("/reset-password")
    public ResponseEntity<String> resetPassword(
            @Valid @RequestBody ResetPasswordRequest request,
            HttpServletRequest httpRequest) {

        userService.resetPassword(
                request.getToken(),
                request.getNewPassword(),
                httpRequest.getRemoteAddr(),
                httpRequest.getHeader("User-Agent")
        );

        return ResponseEntity.ok(
                "Password reset successful"
        );
    }
}