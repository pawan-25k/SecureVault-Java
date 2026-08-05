package com.securevault.dto;

import com.securevault.entity.Permission;
import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.*;

import java.time.LocalDateTime;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
@JsonInclude(JsonInclude.Include.NON_NULL)
public class ShareCredentialResponse {

    private Long shareId;
    private Long credentialId;

    // Credential Details
    private String title;
    private String websiteUrl;
    private String username;
    private String password;
    private String notes;

    // Sharing Details
    private String ownerEmail;
    private String sharedWithEmail;
    private Permission permission;
    private LocalDateTime sharedAt;
    private LocalDateTime expiresAt;
    private boolean active;
}