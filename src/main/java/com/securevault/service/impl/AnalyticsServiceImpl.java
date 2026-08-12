package com.securevault.service.impl;

import com.securevault.entity.AuditLog;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.CredentialRepository;
import com.securevault.repository.CredentialShareRepository; // Added Import
import com.securevault.service.AnalyticsService;
import com.securevault.service.CredentialService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class AnalyticsServiceImpl implements AnalyticsService {

    private final AuditLogRepository auditLogRepository;
    private final CredentialRepository credentialRepository;
    private final CredentialService credentialService;
    private final CredentialShareRepository credentialShareRepository; // Added Dependency

    @Override
    @Transactional(readOnly = true)
    public Map<String, Object> getLoginActivity(String email) {

        long successfulLogins =
                auditLogRepository.countByActionAndPerformedBy(
                        "LOGIN_SUCCESS",
                        email
                );

        long failedLogins =
                auditLogRepository.countByActionAndPerformedBy(
                        "LOGIN_FAILED",
                        email
                );

        long newDeviceLogins =
                auditLogRepository.countByActionAndPerformedBy(
                        "NEW_DEVICE_LOGIN",
                        email
                );

        long securityAlerts =
                auditLogRepository.countByActionAndPerformedBy(
                        "SECURITY_ALERT",
                        email
                );

        long totalAttempts =
                successfulLogins + failedLogins;

        List<AuditLog> recentActivity =
                auditLogRepository
                        .findTop10ByPerformedByAndActionInOrderByTimestampDesc(
                                email,
                                List.of(
                                        "LOGIN_SUCCESS",
                                        "LOGIN_FAILED",
                                        "NEW_DEVICE_LOGIN",
                                        "SECURITY_ALERT"
                                )
                        );

        Map<String, Object> report = new HashMap<>();

        report.put("totalLoginAttempts", totalAttempts);
        report.put("successfulLogins", successfulLogins);
        report.put("failedLogins", failedLogins);
        report.put("newDeviceLogins", newDeviceLogins);
        report.put("securityAlerts", securityAlerts);
        report.put("recentActivity", recentActivity);

        return report;
    }

    @Override
    @Transactional(readOnly = true)
    public Map<String, Object> getSecuritySummary(String email) {

        long failedLogins =
                auditLogRepository.countByPerformedByAndAction(
                        email,
                        "LOGIN_FAILED"
                );

        long securityAlerts =
                auditLogRepository.countByPerformedByAndAction(
                        email,
                        "SECURITY_ALERT"
                );

        long newDeviceLogins =
                auditLogRepository.countByPerformedByAndAction(
                        email,
                        "NEW_DEVICE_LOGIN"
                );

        long highRiskEvents =
                auditLogRepository.countByPerformedByAndRiskLevel(
                        email,
                        "HIGH"
                );

        List<AuditLog> recentAlerts =
                auditLogRepository
                        .findTop10ByPerformedByAndActionOrderByTimestampDesc(
                                email,
                                "SECURITY_ALERT"
                        );

        Map<String, Object> summary = new HashMap<>();

        summary.put("failedLoginCount", failedLogins);
        summary.put("securityAlertCount", securityAlerts);
        summary.put("newDeviceLoginCount", newDeviceLogins);
        summary.put("highRiskEventCount", highRiskEvents);
        summary.put("recentSecurityAlerts", recentAlerts);

        return summary;
    }

    @Override
    @Transactional(readOnly = true)
    public Map<String, Object> getDashboard(String email) {

        long totalCredentials =
                credentialRepository.countByUserEmailAndDeletedFalse(email);

        Map<String, Object> passwordHealth =
                credentialService.getPasswordHealth(email);

        long weakPasswords = 0;
        Object weakValue = passwordHealth.get("weakPasswords");
        if (weakValue instanceof Number) {
            weakPasswords = ((Number) weakValue).longValue();
        }

        long failedLogins =
                auditLogRepository.countByPerformedByAndAction(
                        email,
                        "LOGIN_FAILED"
                );

        long sharedCredentials =
                credentialShareRepository
                        .findByOwnerEmailAndActiveTrue(email)
                        .size();

        List<AuditLog> recentAlerts =
                auditLogRepository
                        .findTop10ByPerformedByAndActionOrderByTimestampDesc(
                                email,
                                "SECURITY_ALERT"
                        );

        List<AuditLog> recentActivity =
                auditLogRepository
                        .findTop10ByPerformedByOrderByTimestampDesc(
                                email
                        );

        Map<String, Object> dashboard = new HashMap<>();

        dashboard.put("totalCredentials", totalCredentials);
        dashboard.put("sharedCredentials", sharedCredentials);
        dashboard.put("weakPasswordCount", weakPasswords);
        dashboard.put("failedLoginCount", failedLogins);
        dashboard.put("recentSecurityAlerts", recentAlerts);
        dashboard.put("recentUserActivity", recentActivity);

        return dashboard;
    }
}