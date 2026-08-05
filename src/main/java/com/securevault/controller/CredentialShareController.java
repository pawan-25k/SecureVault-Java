package com.securevault.controller;

import com.securevault.dto.ShareCredentialRequest;
import com.securevault.dto.ShareCredentialResponse;
import com.securevault.dto.UpdateSharePermissionRequest;
import com.securevault.service.CredentialShareService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/share")
public class CredentialShareController {

    private final CredentialShareService credentialShareService;

    public CredentialShareController(CredentialShareService credentialShareService) {
        this.credentialShareService = credentialShareService;
    }

    @PostMapping
    public ResponseEntity<ShareCredentialResponse> shareCredential(
            @Valid @RequestBody ShareCredentialRequest request,
            Authentication authentication) {

        String ownerEmail = authentication.getName();
        ShareCredentialResponse response = credentialShareService.shareCredential(request, ownerEmail);
        return new ResponseEntity<>(response, HttpStatus.CREATED);
    }

    @GetMapping("/received")
    public ResponseEntity<List<ShareCredentialResponse>> getReceivedShares(Authentication authentication) {
        String userEmail = authentication.getName();
        List<ShareCredentialResponse> shares = credentialShareService.getReceivedShares(userEmail);
        return ResponseEntity.ok(shares);
    }
    @PutMapping("/{shareId}")
    public ResponseEntity<ShareCredentialResponse> updatePermission(
            @PathVariable Long shareId,
            @Valid @RequestBody UpdateSharePermissionRequest request,
            Authentication authentication) {

        String ownerEmail = authentication.getName();
        ShareCredentialResponse response = credentialShareService.updatePermission(shareId, request, ownerEmail);
        return ResponseEntity.ok(response);
    }
    @DeleteMapping("/{shareId}")
    public ResponseEntity<Void> revokeShare(
            @PathVariable Long shareId,
            Authentication authentication) {

        String ownerEmail = authentication.getName();
        credentialShareService.revokeShare(shareId, ownerEmail);

        return ResponseEntity.noContent().build();
    }
}