package com.securevault.dto;

import com.securevault.entity.Permission;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.*;

import java.time.LocalDateTime;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class ShareCredentialRequest {

    @NotNull(message = "Credential ID is required")
    private Long credentialId;

    @NotBlank(message = "Target user email is required")
    @Email(message = "Invalid email format")
    private String sharedWithEmail;

    @NotNull(message = "Permission type is required")
    private Permission permission;

    private LocalDateTime expiresAt;
}