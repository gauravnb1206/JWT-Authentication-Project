package com.example.auth.JWT.Authentication.Project.payload;

import lombok.*;

import java.util.Set;

@Setter
@Getter
@Data
@AllArgsConstructor
@NoArgsConstructor
public class LoginResponse {
    private String token;
    private String type = "Bearer";
    private String username;
    private Set<String> roles;
}
