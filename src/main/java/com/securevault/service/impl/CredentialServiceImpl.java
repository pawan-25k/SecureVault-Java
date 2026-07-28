package com.securevault.service.impl;

import com.securevault.dto.CredentialRequest;
import com.securevault.dto.CredentialResponse;
import com.securevault.entity.AuditLog;
import com.securevault.entity.Credential;
import com.securevault.entity.User;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.CredentialRepository;
import com.securevault.repository.UserRepository;

import com.securevault.security.AESService;
import com.securevault.service.CredentialService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.stream.Collectors;

@Service
public class CredentialServiceImpl implements CredentialService {

    private final CredentialRepository credentialRepository;
    private final UserRepository userRepository;
    private final AESService aesService;
    private final AuditLogRepository auditLogRepository;

    public CredentialServiceImpl(
            CredentialRepository credentialRepository,
            UserRepository userRepository,
            AESService aesService,
            AuditLogRepository auditLogRepository) {
        this.credentialRepository = credentialRepository;
        this.userRepository = userRepository;
        this.aesService = aesService;
        this.auditLogRepository = auditLogRepository;
    }

    @Override
    @Transactional
    public CredentialResponse save(CredentialRequest request, String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User not found: " + email));

        Credential credential = new Credential();
        credential.setTitle(request.getTitle());
        credential.setWebsite(request.getWebsite());
        credential.setUsername(request.getUsername());
        credential.setEncryptedPassword(aesService.encrypt(request.getPassword()));
        credential.setNotes(request.getNotes());
        credential.setUser(user);

        Credential saved = credentialRepository.save(credential);

        // Audit Logging via Helper Method
        saveAuditLog("CREATE", saved.getId(), email);

        return mapToResponse(saved);
    }

    @Override
    public List<CredentialResponse> getAll(String email) {
        return credentialRepository.findByUserEmail(email)
                .stream()
                .map(this::mapToResponse)
                .collect(Collectors.toList());
    }

    @Override
    @Transactional
    public CredentialResponse update(Long id, CredentialRequest request, String email) {
        Credential credential = credentialRepository.findByIdAndUserEmail(id, email)
                .orElseThrow(() -> new RuntimeException("Credential not found or unauthorized"));

        credential.setTitle(request.getTitle());
        credential.setWebsite(request.getWebsite());
        credential.setUsername(request.getUsername());
        credential.setEncryptedPassword(aesService.encrypt(request.getPassword()));
        credential.setNotes(request.getNotes());

        Credential updated = credentialRepository.save(credential);

        // Audit Logging via Helper Method
        saveAuditLog("UPDATE", updated.getId(), email);

        return mapToResponse(updated);
    }

    @Override
    @Transactional
    public void delete(Long id, String email) {
        Credential credential = credentialRepository.findByIdAndUserEmail(id, email)
                .orElseThrow(() -> new RuntimeException("Credential not found or unauthorized"));

        credentialRepository.delete(credential);

        // Audit Logging via Helper Method
        saveAuditLog("DELETE", id, email);
    }


    // Private Helper Method to keep code DRY
    private void saveAuditLog(String action, Long entityId, String performedBy) {
        AuditLog auditLog = AuditLog.builder()
                .action(action)
                .entityType("Credential")
                .entityId(entityId)
                .performedBy(performedBy)
                .build();
        auditLogRepository.save(auditLog);

    }

    private CredentialResponse mapToResponse(Credential credential) {
        return new CredentialResponse(
                credential.getId(),
                credential.getTitle(),
                credential.getWebsite(),
                credential.getUsername(),
                aesService.decrypt(credential.getEncryptedPassword()),
                credential.getNotes()
        );
    }
}