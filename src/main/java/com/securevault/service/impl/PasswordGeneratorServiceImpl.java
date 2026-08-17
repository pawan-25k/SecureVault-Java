package com.securevault.service.impl;

import com.securevault.service.PasswordGeneratorService;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

@Service
public class PasswordGeneratorServiceImpl
        implements PasswordGeneratorService {

    private static final String UPPERCASE =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    private static final String LOWERCASE =
            "abcdefghijklmnopqrstuvwxyz";

    private static final String NUMBERS =
            "0123456789";

    private static final String SPECIAL =
            "!@#$%^&*()-_=+[]{}<>?";

    private final SecureRandom random = new SecureRandom();

    @Override
    public String generatePassword(
            int length,
            boolean uppercase,
            boolean lowercase,
            boolean numbers,
            boolean specialCharacters) {

        if (length < 8 || length > 128) {
            throw new IllegalArgumentException(
                    "Password length must be between 8 and 128"
            );
        }

        StringBuilder characterPool = new StringBuilder();
        List<Character> password = new ArrayList<>();

        if (uppercase) {
            characterPool.append(UPPERCASE);
            password.add(randomCharacter(UPPERCASE));
        }

        if (lowercase) {
            characterPool.append(LOWERCASE);
            password.add(randomCharacter(LOWERCASE));
        }

        if (numbers) {
            characterPool.append(NUMBERS);
            password.add(randomCharacter(NUMBERS));
        }

        if (specialCharacters) {
            characterPool.append(SPECIAL);
            password.add(randomCharacter(SPECIAL));
        }

        if (characterPool.isEmpty()) {
            throw new IllegalArgumentException(
                    "At least one character type must be selected"
            );
        }

        while (password.size() < length) {
            password.add(
                    randomCharacter(characterPool.toString())
            );
        }

        Collections.shuffle(password, random);

        StringBuilder result = new StringBuilder();

        for (char character : password) {
            result.append(character);
        }

        return result.toString();
    }

    private char randomCharacter(String characters) {
        return characters.charAt(
                random.nextInt(characters.length())
        );
    }
}