package com.securevault.dto;

import java.time.LocalDateTime;

public class PasswordHistoryResponse {

    private Long id;
    private String password;
    private Integer version;
    private LocalDateTime createdAt;

    public PasswordHistoryResponse() {}

    public PasswordHistoryResponse(Long id, String password, Integer version, LocalDateTime createdAt) {
        this.id = id;
        this.password = password;
        this.version = version;
        this.createdAt = createdAt;
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    public Integer getVersion() {
        return version;
    }

    public void setVersion(Integer version) {
        this.version = version;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }
}