package com.securevault.service;

public interface AsyncService {

    void sendEmailNotification(String email, String subject);

    void logActivity(String activity);

    void recalculatePasswordStrength(Long credentialId);
}