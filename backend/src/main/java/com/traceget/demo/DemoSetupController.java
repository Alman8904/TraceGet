package com.traceget.demo;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.context.annotation.Profile;

@RestController
@RequestMapping("/api/v1/demo")
@Profile("dev")
public class DemoSetupController {
    private final DemoSetupService setupService;

    public DemoSetupController(DemoSetupService setupService) {
        this.setupService = setupService;
    }

    @PostMapping("/setup")
    public DemoSetupResponse setup(@RequestParam("mode") String mode) {
        return setupService.setup(mode);
    }
}
