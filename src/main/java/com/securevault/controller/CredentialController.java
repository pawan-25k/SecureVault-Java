package com.securevault.controller;

import com.securevault.dto.CredentialRequest;
import com.securevault.dto.CredentialResponse;
import com.securevault.service.CredentialService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/credentials")
public class CredentialController {

    private final CredentialService credentialService;

    public CredentialController(CredentialService credentialService) {
        this.credentialService = credentialService;
    }

    @PostMapping
    public ResponseEntity<CredentialResponse> save(
            @Valid @RequestBody CredentialRequest request,
            Authentication authentication) {

        return ResponseEntity.ok(credentialService.save(request, authentication.getName()));
    }

    @GetMapping
    public ResponseEntity<List<CredentialResponse>> getAll(Authentication authentication) {
        return ResponseEntity.ok(credentialService.getAll(authentication.getName()));
    }

    @PutMapping("/{id}")
    public ResponseEntity<CredentialResponse> update(
            @PathVariable Long id,
            @Valid @RequestBody CredentialRequest request,
            Authentication authentication) {

        return ResponseEntity.ok(credentialService.update(id, request, authentication.getName()));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(
            @PathVariable Long id,
            Authentication authentication) {

        credentialService.delete(id, authentication.getName());
        return ResponseEntity.noContent().build();
    }
}