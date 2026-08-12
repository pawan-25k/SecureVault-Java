package com.securevault.controller;

import com.securevault.service.AnalyticsService;
import com.securevault.service.CredentialService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/analytics")
public class AnalyticsController {

    private final CredentialService credentialService;
    private final AnalyticsService analyticsService;

    public AnalyticsController(
            CredentialService credentialService,
            AnalyticsService analyticsService) {

        this.credentialService = credentialService;
        this.analyticsService = analyticsService;
    }

    @GetMapping("/password-health")
    public ResponseEntity<Map<String, Object>> getPasswordHealth(
            Authentication authentication) {

        String email = authentication.getName();

        return ResponseEntity.ok(
                credentialService.getPasswordHealth(email)
        );
    }
    @GetMapping("/login-activity")
    public ResponseEntity<Map<String, Object>> getLoginActivity(
            Authentication authentication) {

        String email = authentication.getName();

        return ResponseEntity.ok(
                analyticsService.getLoginActivity(email)
        );
    }
    @GetMapping("/security-summary")
    public ResponseEntity<Map<String, Object>> getSecuritySummary(
            Authentication authentication) {

        String email = authentication.getName();

        return ResponseEntity.ok(
                analyticsService.getSecuritySummary(email)
        );
    }
    @GetMapping("/dashboard")
    public ResponseEntity<Map<String, Object>> getDashboard(
            Authentication authentication) {

        String email = authentication.getName();

        return ResponseEntity.ok(
                analyticsService.getDashboard(email)
        );
    }
}