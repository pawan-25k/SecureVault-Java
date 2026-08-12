package com.securevault.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class CachedCredentialResponse {

    private Long id;
    private String title;
    private String username;
    private String website;
    private String encryptedPassword;
    private String notes;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;
}