package com.securevault.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.*;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class CredentialRequest {

    @NotBlank
    private String title;

    private String website;

    @NotBlank
    private String username;

    @NotBlank
    private String password;

    private String notes;
}