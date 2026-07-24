package com.securevault.dto;

import lombok.*;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class CredentialResponse {

    private Long id;
    private String title;
    private String website;
    private String username;
    private String password;
    private String notes;
}