package com.securevault.repository;

import com.securevault.entity.Credential;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
import java.util.Optional;

public interface CredentialRepository extends JpaRepository<Credential, Long> {
    List<Credential> findByUserEmail(String email);
    Optional<Credential> findByIdAndUserEmail(Long id, String email);
}