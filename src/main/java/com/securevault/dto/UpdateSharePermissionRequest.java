package com.securevault.dto;

import com.securevault.entity.Permission;
import jakarta.validation.constraints.NotNull;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class UpdateSharePermissionRequest {

    @NotNull(message = "Permission is required")
    private Permission permission;
}