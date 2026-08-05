package com.securevault.service;

import com.securevault.dto.ShareCredentialRequest;
import com.securevault.dto.ShareCredentialResponse;
import com.securevault.dto.UpdateSharePermissionRequest;

import java.util.List;

public interface CredentialShareService {
    ShareCredentialResponse shareCredential(ShareCredentialRequest request, String ownerEmail);

    List<ShareCredentialResponse> getReceivedShares(String userEmail);
    ShareCredentialResponse updatePermission(
            Long shareId,
            UpdateSharePermissionRequest request,
            String ownerEmail
    );
    void revokeShare(Long shareId, String ownerEmail);

}