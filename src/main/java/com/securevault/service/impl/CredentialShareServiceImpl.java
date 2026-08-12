package com.securevault.service.impl;

import com.securevault.dto.ShareCredentialRequest;
import com.securevault.dto.ShareCredentialResponse;
import com.securevault.dto.UpdateSharePermissionRequest;
import com.securevault.entity.AuditLog;
import com.securevault.entity.Credential;
import com.securevault.entity.CredentialShare;
import com.securevault.entity.Permission;
import com.securevault.entity.User;
import com.securevault.exception.CredentialAlreadySharedException;
import com.securevault.exception.InvalidCredentialStateException;
import com.securevault.exception.ResourceNotFoundException;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.CredentialRepository;
import com.securevault.repository.CredentialShareRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.AESService;
import com.securevault.service.AsyncService;
import com.securevault.service.CredentialAuthorizationService;
import com.securevault.service.CredentialShareService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.stream.Collectors;

@Slf4j
@Service
@RequiredArgsConstructor
public class CredentialShareServiceImpl implements CredentialShareService {

    private final CredentialRepository credentialRepository;
    private final UserRepository userRepository;
    private final CredentialShareRepository credentialShareRepository;
    private final AuditLogRepository auditLogRepository;
    private final AsyncService asyncService;
    private final AESService aesService;
    private final CredentialAuthorizationService authorizationService;

    @Override
    @Transactional
    public ShareCredentialResponse shareCredential(ShareCredentialRequest request, String ownerEmail) {

        // 1. Retrieve Credential
        Credential credential = credentialRepository.findById(request.getCredentialId())
                .orElseThrow(() -> new ResourceNotFoundException("Credential not found with ID: " + request.getCredentialId()));

        // 2. Delegate Ownership/Share Authorization Check
        authorizationService.canShare(credential, ownerEmail);

        // 3. Credential must not be soft deleted
        if (credential.isDeleted()) {
            log.warn("User [{}] attempted to share deleted credential [{}]", ownerEmail, credential.getId());
            throw new InvalidCredentialStateException("Deleted credentials cannot be shared.");
        }

        // 4. Retrieve user to share with
        User sharedUser = userRepository.findByEmail(request.getSharedWithEmail())
                .orElseThrow(() -> new ResourceNotFoundException("User not found: " + request.getSharedWithEmail()));

        // 5. Prevent self-sharing
        if (credential.getUser().getEmail().equals(sharedUser.getEmail())) {
            log.warn("User [{}] attempted self-sharing on credential [{}]", ownerEmail, credential.getId());
            throw new InvalidCredentialStateException("You cannot share a credential with yourself.");
        }

        // 6. Check for existing active share
        boolean alreadyShared = credentialShareRepository
                .findByCredentialIdAndSharedWithUserEmailAndActiveTrue(
                        request.getCredentialId(),
                        request.getSharedWithEmail()
                ).isPresent();

        if (alreadyShared) {
            log.warn("Duplicate share attempt for credential [{}] with user [{}]", credential.getId(), request.getSharedWithEmail());
            throw new CredentialAlreadySharedException("Credential already shared with this user.");
        }

        // 7. Save share
        CredentialShare share = CredentialShare.builder()
                .credential(credential)
                .owner(credential.getUser())
                .sharedWithUser(sharedUser)
                .permission(request.getPermission())
                .expiresAt(request.getExpiresAt())
                .active(true)
                .build();

        CredentialShare savedShare = credentialShareRepository.save(share);

        // 8. Audit Log & Async Activity Logging
        auditLogRepository.save(AuditLog.builder()
                .action("SHARE")
                .entityType("Credential")
                .entityId(credential.getId())
                .performedBy(ownerEmail)
                .build());

        log.info("Credential [{}] shared with [{}] by [{}]", credential.getId(), sharedUser.getEmail(), ownerEmail);
        asyncService.logActivity(String.format("Credential \"%s\" shared with %s", credential.getTitle(), sharedUser.getEmail()));

        return mapToShareResponse(savedShare);
    }

    @Override
    @Transactional(readOnly = true)
    public List<ShareCredentialResponse> getReceivedShares(String email) {
        // OPTIMIZED: Use optimized repository method that fetches all relations in one query
        List<CredentialShare> activeShares = credentialShareRepository
                .findReceivedSharesWithDetails(email);

        LocalDateTime now = LocalDateTime.now();

        return activeShares.stream()
                .filter(share -> share.getExpiresAt() == null || share.getExpiresAt().isAfter(now))
                .filter(share -> !share.getCredential().isDeleted())
                .map(this::mapToReceivedShareResponse)
                .collect(Collectors.toList());
    }

    @Override
    @Transactional
    public ShareCredentialResponse updatePermission(
            Long shareId,
            UpdateSharePermissionRequest request,
            String ownerEmail) {

        // OPTIMIZED: Use findByIdWithDetails to fetch all relations in one query
        CredentialShare share = credentialShareRepository.findByIdWithDetails(shareId)
                .orElseThrow(() -> new ResourceNotFoundException("Credential share not found with ID: " + shareId));

        // Delegate Ownership/Share Authorization Check using the underlying credential
        authorizationService.canShare(share.getCredential(), ownerEmail);

        if (!share.isActive() || (share.getExpiresAt() != null && share.getExpiresAt().isBefore(LocalDateTime.now()))) {
            log.warn("Attempted permission update on invalid/expired share [{}] by [{}]", shareId, ownerEmail);
            throw new InvalidCredentialStateException("Cannot update an inactive or expired share.");
        }

        if (share.getPermission() == request.getPermission()) {
            log.warn("No-op permission change attempt on share [{}]", shareId);
            throw new InvalidCredentialStateException("Permission is already set to the requested value.");
        }

        Permission oldPermission = share.getPermission();
        share.setPermission(request.getPermission());
        CredentialShare updatedShare = credentialShareRepository.save(share);

        auditLogRepository.save(AuditLog.builder()
                .action("UPDATE_SHARE_PERMISSION")
                .entityType("CredentialShare")
                .entityId(share.getId())
                .performedBy(ownerEmail)
                .build());

        log.info("Share [{}] permission changed from [{}] to [{}]", shareId, oldPermission, request.getPermission());
        asyncService.logActivity(String.format(
                "Updated sharing permission for credential \"%s\" from %s to %s",
                share.getCredential().getTitle(), oldPermission, request.getPermission()
        ));

        return mapToShareResponse(updatedShare);
    }

    @Override
    @Transactional
    public void revokeShare(Long shareId, String ownerEmail) {

        // OPTIMIZED: Use findByIdWithDetails to fetch all relations in one query
        CredentialShare share = credentialShareRepository.findByIdWithDetails(shareId)
                .orElseThrow(() -> new ResourceNotFoundException("Credential share not found with ID: " + shareId));

        // Delegate Ownership/Share Authorization Check
        authorizationService.canShare(share.getCredential(), ownerEmail);

        if (!share.isActive()) {
            log.warn("Attempted duplicate revocation of share [{}] by [{}]", shareId, ownerEmail);
            throw new InvalidCredentialStateException("Share has already been revoked.");
        }

        share.setActive(false);
        credentialShareRepository.save(share);

        auditLogRepository.save(AuditLog.builder()
                .action("REVOKE_SHARE")
                .entityType("Credential")
                .entityId(share.getCredential().getId())
                .performedBy(ownerEmail)
                .build());

        log.info("Share [{}] revoked by [{}]", shareId, ownerEmail);
        asyncService.logActivity(String.format(
                "Revoked credential share for \"%s\"",
                share.getCredential().getTitle()
        ));
    }

    private ShareCredentialResponse mapToShareResponse(CredentialShare share) {
        return ShareCredentialResponse.builder()
                .shareId(share.getId())
                .credentialId(share.getCredential().getId())
                .ownerEmail(share.getOwner().getEmail())
                .sharedWithEmail(share.getSharedWithUser().getEmail())
                .permission(share.getPermission())
                .sharedAt(share.getSharedAt())
                .expiresAt(share.getExpiresAt())
                .active(share.isActive())
                .build();
    }

    private ShareCredentialResponse mapToReceivedShareResponse(CredentialShare share) {
        Credential credential = share.getCredential();
        String decryptedPassword = aesService.decrypt(credential.getEncryptedPassword());

        return ShareCredentialResponse.builder()
                .shareId(share.getId())
                .credentialId(credential.getId())
                .title(credential.getTitle())
                .websiteUrl(credential.getWebsite())
                .username(credential.getUsername())
                .password(decryptedPassword)
                .notes(credential.getNotes())
                .ownerEmail(share.getOwner().getEmail())
                .sharedWithEmail(share.getSharedWithUser().getEmail())
                .permission(share.getPermission())
                .sharedAt(share.getSharedAt())
                .expiresAt(share.getExpiresAt())
                .active(share.isActive())
                .build();
    }
}