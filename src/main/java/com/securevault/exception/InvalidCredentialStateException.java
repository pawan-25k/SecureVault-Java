package com.securevault.exception;

public class InvalidCredentialStateException extends RuntimeException {
    public InvalidCredentialStateException(String message) {
        super(message);
    }
}
