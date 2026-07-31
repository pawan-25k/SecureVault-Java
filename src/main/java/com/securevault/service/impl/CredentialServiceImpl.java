package com.securevault.service.impl;

import com.securevault.dto.CredentialRequest;
import com.securevault.dto.CredentialResponse;
import com.securevault.dto.PasswordHistoryResponse;
import com.securevault.entity.AuditLog;
import com.securevault.entity.Credential;
import com.securevault.entity.PasswordHistory;
import com.securevault.entity.User;
import com.securevault.exception.InvalidCredentialStateException;
import com.securevault.exception.PasswordReuseException;
import com.securevault.repository.AuditLogRepository;
import com.securevault.repository.CredentialRepository;
import com.securevault.repository.PasswordHistoryRepository;
import com.securevault.repository.UserRepository;
import com.securevault.security.AESService;
import com.securevault.service.AsyncService;
import com.securevault.service.CredentialService;
import com.securevault.specification.CredentialSpecification;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.stream.Collectors;

@Slf4j
@Service
public class CredentialServiceImpl implements CredentialService {

    private final CredentialRepository credentialRepository;
    private final UserRepository userRepository;
    private final AESService aesService;
    private final AuditLogRepository auditLogRepository;
    private final PasswordHistoryRepository passwordHistoryRepository;
    private final AsyncService asyncService;

    public CredentialServiceImpl(
            CredentialRepository credentialRepository,
            UserRepository userRepository,
            AESService aesService,
            AuditLogRepository auditLogRepository,
            PasswordHistoryRepository passwordHistoryRepository,
            AsyncService asyncService) {
        this.credentialRepository = credentialRepository;
        this.userRepository = userRepository;
        this.aesService = aesService;
        this.auditLogRepository = auditLogRepository;
        this.passwordHistoryRepository = passwordHistoryRepository;
        this.asyncService = asyncService;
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

        // Save initial password history (Version 1)
        savePasswordHistory(saved, saved.getEncryptedPassword(), 1);

        // Audit Logging
        saveAuditLog("CREATE", saved.getId(), email);

        // 3.3 Trigger Async Activity Logging
        log.info("Request Thread : {}", Thread.currentThread().getName());
        asyncService.logActivity("Credential created: " + saved.getTitle());

        return mapToResponse(saved);
    }

    @Override
    public List<CredentialResponse> getAll(String email) {
        return credentialRepository.findByUserEmailAndDeletedFalse(email)
                .stream()
                .map(this::mapToResponse)
                .collect(Collectors.toList());
    }

    @Override
    public Page<CredentialResponse> getAllPaginated(
            String email,
            String title,
            String username,
            String website,
            Pageable pageable) {

        Specification<Credential> spec = CredentialSpecification.filterCredentials(email, title, username, website);

        return credentialRepository.findAll(spec, pageable)
                .map(this::mapToResponse);
    }

    @Override
    @Transactional
    public CredentialResponse update(Long id, CredentialRequest request, String email) {
        Credential credential = credentialRepository.findByIdAndUserEmailAndDeletedFalse(id, email)
                .orElseThrow(() -> new RuntimeException("Credential not found or unauthorized"));

        // 1. Fetch current password history
        var history = passwordHistoryRepository.findTop5ByCredentialIdOrderByVersionDesc(id);

        // 2. Check if the password actually changed
        String currentDecryptedPassword = aesService.decrypt(credential.getEncryptedPassword());
        boolean isPasswordChanged = !currentDecryptedPassword.equals(request.getPassword());

        // 3. If password IS changed, enforce that it wasn't used in the last 5 versions
        if (isPasswordChanged) {
            for (var entry : history) {
                String decryptedOldPassword = aesService.decrypt(entry.getEncryptedPassword());
                if (decryptedOldPassword.equals(request.getPassword())) {
                    throw new PasswordReuseException("Password cannot be one of the last 5 used passwords");
                }
            }

            int nextVersion = history.isEmpty() ? 1 : history.get(0).getVersion() + 1;
            savePasswordHistory(credential, credential.getEncryptedPassword(), nextVersion);

            credential.setEncryptedPassword(aesService.encrypt(request.getPassword()));
        }

        credential.setTitle(request.getTitle());
        credential.setWebsite(request.getWebsite());
        credential.setUsername(request.getUsername());
        credential.setNotes(request.getNotes());

        Credential updated = credentialRepository.save(credential);

        // Audit Logging
        saveAuditLog("UPDATE", updated.getId(), email);

        // 3.4 Trigger Password Strength recalculation ONLY if password changed
        if (isPasswordChanged) {
            log.info("Request Thread : {}", Thread.currentThread().getName());
            asyncService.recalculatePasswordStrength(updated.getId());
        }

        return mapToResponse(updated);
    }

    @Override
    @Transactional
    public void delete(Long id, String email) {
        Credential credential = credentialRepository.findByIdAndUserEmailAndDeletedFalse(id, email)
                .orElseThrow(() -> new RuntimeException("Credential not found or unauthorized"));

        credential.setDeleted(true);
        credential.setDeletedAt(LocalDateTime.now());
        credentialRepository.save(credential);

        saveAuditLog("DELETE", id, email);
    }

    @Override
    public List<PasswordHistoryResponse> getPasswordHistory(Long credentialId, String email) {
        Credential credential = credentialRepository.findByIdAndUserEmailAndDeletedFalse(credentialId, email)
                .orElseThrow(() -> new RuntimeException("Credential not found or unauthorized"));

        return passwordHistoryRepository.findTop5ByCredentialIdOrderByVersionDesc(credential.getId())
                .stream()
                .map(history -> new PasswordHistoryResponse(
                        history.getId(),
                        aesService.decrypt(history.getEncryptedPassword()),
                        history.getVersion(),
                        history.getCreatedAt()
                ))
                .collect(Collectors.toList());
    }

    @Override
    @Transactional
    public CredentialResponse restore(Long id, String email) {
        Credential credential = credentialRepository.findByIdAndUserEmail(id, email)
                .orElseThrow(() -> new RuntimeException("Credential not found or unauthorized"));

        credential.setDeleted(false);
        credential.setDeletedAt(null);

        Credential restored = credentialRepository.save(credential);

        saveAuditLog("RESTORE", restored.getId(), email);

        return mapToResponse(restored);
    }

    @Override
    public List<CredentialResponse> getDeletedCredentials(String email) {
        return credentialRepository.findByUserEmailAndDeletedTrue(email)
                .stream()
                .map(this::mapToResponse)
                .collect(Collectors.toList());
    }

    @Override
    @Transactional
    public void permanentlyDelete(Long id, String email) {
        Credential credential = credentialRepository.findByIdAndUserEmail(id, email)
                .orElseThrow(() -> new RuntimeException("Credential not found or unauthorized"));

        if (!credential.isDeleted()) {
            throw new InvalidCredentialStateException("Credential must be moved to trash before permanent deletion.");
        }

        saveAuditLog("PERMANENT_DELETE", id, email);
        credentialRepository.delete(credential);
    }

    private void saveAuditLog(String action, Long entityId, String performedBy) {
        AuditLog auditLog = AuditLog.builder()
                .action(action)
                .entityType("Credential")
                .entityId(entityId)
                .performedBy(performedBy)
                .build();
        auditLogRepository.save(auditLog);
    }

    private void savePasswordHistory(Credential credential, String encryptedPassword, int version) {
        PasswordHistory history = PasswordHistory.builder()
                .credential(credential)
                .encryptedPassword(encryptedPassword)
                .version(version)
                .build();
        passwordHistoryRepository.save(history);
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