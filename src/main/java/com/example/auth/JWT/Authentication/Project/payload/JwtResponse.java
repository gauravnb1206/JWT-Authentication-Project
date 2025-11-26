package com.example.auth.JWT.Authentication.Project.payload;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.util.List;

@Setter
@Getter
@AllArgsConstructor
@NoArgsConstructor
public class JwtResponse{
    private String token;
    private String type;
    private String username;
    private List<String> roles;


    public <T> JwtResponse(String token, @NotBlank(message = "Username is required") String username, List<T> ts) {
    }
}


