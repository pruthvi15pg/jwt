package com.youtube.jwt.controller;



import com.youtube.jwt.util.JwtUtil;
import io.jsonwebtoken.Claims;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
public class PayloadController {

    private final JwtUtil jwtUtil;

    public PayloadController(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil;
    }

    @GetMapping("/payload")
    public ResponseEntity<?> getPayload(@RequestHeader("Authorization") String authHeader) {
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            return ResponseEntity.badRequest().body("Missing or invalid Authorization header");
        }

        String token = authHeader.substring(7); // Remove "Bearer "

        try {
            Claims claims = jwtUtil.extractAllClaims(token);

            Map<String, Object> payload = new HashMap<>();
            payload.put("username", claims.getSubject());
            payload.put("issuedAt", claims.getIssuedAt());
            payload.put("expiration", claims.getExpiration());
            
            // Add any other custom claims if they exist
            for (Map.Entry<String, Object> entry : claims.entrySet()) {
                payload.putIfAbsent(entry.getKey(), entry.getValue());
            }

            return ResponseEntity.ok(payload);
        } catch (Exception e) {
            return ResponseEntity.status(401).body("Invalid or expired token");
        }
    }
}

