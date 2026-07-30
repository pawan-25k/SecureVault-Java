package com.securevault.repository;

import com.securevault.entity.Credential;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface CredentialRepository extends
        JpaRepository<Credential, Long>,
        JpaSpecificationExecutor<Credential> {

    List<Credential> findByUserEmail(String email);

    Optional<Credential> findByIdAndUserEmail(Long id, String email);
}