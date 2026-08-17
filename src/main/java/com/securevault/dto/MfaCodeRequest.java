package com.securevault.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class MfaCodeRequest {

    @NotBlank
    @Pattern(regexp = "^\\d{6}$", message = "MFA code must be 6 digits")
    private String code;
}