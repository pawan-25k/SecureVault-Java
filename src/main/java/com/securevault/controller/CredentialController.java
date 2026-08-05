package com.securevault.controller;

import com.securevault.dto.CredentialRequest;
import com.securevault.dto.CredentialResponse;
import com.securevault.dto.PagedResponse;
import com.securevault.dto.PasswordHistoryResponse;
import com.securevault.service.CredentialService;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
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
    public ResponseEntity<PagedResponse<CredentialResponse>> getAll(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size,
            @RequestParam(defaultValue = "id") String sortBy,
            @RequestParam(defaultValue = "asc") String direction,
            @RequestParam(required = false) String title,
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String website,
            Authentication authentication) {

        Sort sort = direction.equalsIgnoreCase("desc")
                ? Sort.by(sortBy).descending()
                : Sort.by(sortBy).ascending();

        Pageable pageable = PageRequest.of(page, size, sort);

        Page<CredentialResponse> result = credentialService.getAllPaginated(
                authentication.getName(),
                title,
                username,
                website,
                pageable
        );

        return ResponseEntity.ok(new PagedResponse<>(result));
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
    @GetMapping("/{id}/history")
    public ResponseEntity<List<PasswordHistoryResponse>> getPasswordHistory(
            @PathVariable Long id,
            Authentication authentication) {

        return ResponseEntity.ok(credentialService.getPasswordHistory(id, authentication.getName()));
    }
    @PatchMapping("/{id}/restore")
    public ResponseEntity<CredentialResponse> restore(
            @PathVariable Long id,
            Authentication authentication) {

        return ResponseEntity.ok(credentialService.restore(id, authentication.getName()));
    }
    @GetMapping("/trash")
    public ResponseEntity<List<CredentialResponse>> getTrash(Authentication authentication) {
        return ResponseEntity.ok(credentialService.getDeletedCredentials(authentication.getName()));
    }

    @DeleteMapping("/{id}/permanent")
    public ResponseEntity<Void> permanentlyDelete(
            @PathVariable Long id,
            Authentication authentication) {

        credentialService.permanentlyDelete(id, authentication.getName());
        return ResponseEntity.noContent().build();
    }
    @GetMapping("/{id}")
    public ResponseEntity<CredentialResponse> getById(
            @PathVariable Long id,
            Authentication authentication) {

        return ResponseEntity.ok(credentialService.getCredentialById(id, authentication.getName()));
    }
}