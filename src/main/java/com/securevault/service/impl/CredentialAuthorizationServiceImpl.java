package com.securevault.service.impl;

import com.securevault.entity.Credential;
import com.securevault.entity.CredentialShare;
import com.securevault.entity.Permission;
import com.securevault.exception.UnauthorizedAccessException;
import com.securevault.repository.CredentialShareRepository;
import com.securevault.service.CredentialAuthorizationService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class CredentialAuthorizationServiceImpl implements CredentialAuthorizationService {

    private final CredentialShareRepository credentialShareRepository;

    @Override
    public void canRead(Credential credential, String userEmail) {
        if (isOwner(credential, userEmail)) {
            return;
        }

        Optional<CredentialShare> activeShare = getValidActiveShare(credential, userEmail);
        if (activeShare.isPresent()) {
            Permission permission = activeShare.get().getPermission();
            if (permission == Permission.READ || permission == Permission.EDIT) {
                return;
            }
        }

        throw new UnauthorizedAccessException("You do not have permission to view this credential.");
    }

    @Override
    public void canEdit(Credential credential, String userEmail) {
        if (isOwner(credential, userEmail)) {
            return;
        }

        Optional<CredentialShare> activeShare = getValidActiveShare(credential, userEmail);
        if (activeShare.isPresent() && activeShare.get().getPermission() == Permission.EDIT) {
            return;
        }

        throw new UnauthorizedAccessException("You do not have permission to edit this credential.");
    }

    @Override
    public void canDelete(Credential credential, String userEmail) {
        if (!isOwner(credential, userEmail)) {
            throw new UnauthorizedAccessException("Only the credential owner can perform delete operations.");
        }
    }

    @Override
    public void canShare(Credential credential, String userEmail) {
        if (!isOwner(credential, userEmail)) {
            throw new UnauthorizedAccessException("Only the credential owner can share or modify sharing settings.");
        }
    }

    private boolean isOwner(Credential credential, String userEmail) {
        return credential.getUser() != null && credential.getUser().getEmail().equals(userEmail);
    }

    private Optional<CredentialShare> getValidActiveShare(Credential credential, String userEmail) {
        LocalDateTime now = LocalDateTime.now(); // Stored once for performance and consistency
        return credentialShareRepository
                .findByCredentialIdAndSharedWithUserEmailAndActiveTrue(credential.getId(), userEmail)
                .filter(share -> share.getExpiresAt() == null || share.getExpiresAt().isAfter(now));
    }
}