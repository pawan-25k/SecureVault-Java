package com.securevault.service;

import java.util.Map;

public interface AnalyticsService {

    Map<String, Object> getLoginActivity(String email);
    Map<String, Object> getSecuritySummary(String email);
    Map<String, Object> getDashboard(String email);
}