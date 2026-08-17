package com.securevault.service;

public interface PasswordGeneratorService {

    String generatePassword(
            int length,
            boolean uppercase,
            boolean lowercase,
            boolean numbers,
            boolean specialCharacters
    );
}