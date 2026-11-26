package com.traceget;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication(excludeName =
        "org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration")
public class TraceGetApplication {
    public static void main(String[] args) {
        SpringApplication.run(TraceGetApplication.class, args);
    }
}
