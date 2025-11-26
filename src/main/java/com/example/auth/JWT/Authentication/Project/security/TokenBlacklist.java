package com.example.auth.JWT.Authentication.Project.security;

import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class TokenBlacklist {
    private final Map<String, Long> blacklist = new ConcurrentHashMap<>();

    public void blacklistToken(String token , long ttlMillis){
        long expiryTime = System.currentTimeMillis() + ttlMillis;
        blacklist.put(token, expiryTime);
    }

    public boolean isBlacklisted(String token) {
        Long expiry = blacklist.get(token);
        if (expiry == null) return false;
        if (System.currentTimeMillis() > expiry) {
            // expired — cleanup
            blacklist.remove(token);
            return false;
        }
        return true;
    }
}
