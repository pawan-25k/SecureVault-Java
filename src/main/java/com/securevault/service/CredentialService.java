package com.securevault.service;

import com.securevault.dto.CredentialRequest;
import com.securevault.dto.CredentialResponse;

import java.util.List;

public interface CredentialService {

    CredentialResponse save(CredentialRequest request, String email);

    List<CredentialResponse> getAll(String email);

    CredentialResponse update(Long id, CredentialRequest request, String email);

    void delete(Long id, String email);
}