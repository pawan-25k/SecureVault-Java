package com.securevault.service;

import com.securevault.entity.Credential;

public interface CredentialAuthorizationService {

    void canRead(Credential credential, String userEmail);

    void canEdit(Credential credential, String userEmail);

    void canDelete(Credential credential, String userEmail);

    void canShare(Credential credential, String userEmail);
}