package com.securevault.service;

import com.securevault.dto.CredentialRequest;
import com.securevault.dto.CredentialResponse;
import com.securevault.dto.PasswordHistoryResponse;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import java.util.List;
import java.util.Map;

public interface CredentialService {

    CredentialResponse save(CredentialRequest request, String email);

    List<CredentialResponse> getAll(String email);
    List<PasswordHistoryResponse> getPasswordHistory(Long credentialId, String email);
    Page<CredentialResponse> getAllPaginated(
            String email,
            String title,
            String username,
            String website,
            Pageable pageable
    );

    CredentialResponse update(Long id, CredentialRequest request, String email);

    void delete(Long id, String email);
    CredentialResponse restore(Long id, String email);
    List<CredentialResponse> getDeletedCredentials(String email);
    void permanentlyDelete(Long id, String email);
    CredentialResponse getCredentialById(Long id, String email);
    Map<String, Object> getPasswordHealth(String email);
}