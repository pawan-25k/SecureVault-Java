package com.securevault.service.impl;

import com.securevault.service.AsyncService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

@Slf4j
@Service
public class AsyncServiceImpl implements AsyncService {

    @Override
    @Async("taskExecutor")
    public void sendEmailNotification(String email, String subject) {

        log.info("Async Email Task");
        log.info("Thread : {}", Thread.currentThread().getName());

        try {
            Thread.sleep(3000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        log.info("Email notification completed for {}", email);
    }

    @Override
    @Async("taskExecutor")
    public void logActivity(String activity) {

        log.info("Async Activity Logging");
        log.info("Thread : {}", Thread.currentThread().getName());

        try {
            Thread.sleep(2000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        log.info("Activity Logged : {}", activity);
    }

    @Override
    @Async("taskExecutor")
    public void recalculatePasswordStrength(Long credentialId) {

        log.info("Async Password Strength Calculation");
        log.info("Thread : {}", Thread.currentThread().getName());

        try {
            Thread.sleep(2500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        log.info("Password strength recalculated for Credential {}", credentialId);
    }

}