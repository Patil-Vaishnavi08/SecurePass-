package com.securepass.securepass.controller;

import com.securepass.securepass.service.PasswordGenerator;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/password")
@CrossOrigin
public class PasswordController {

    @PostMapping("/generate")
    public Map<String, Object> generatePassword(
            @RequestBody Map<String, Object> request) {

        int length = ((Number) request.get("length")).intValue();

        boolean uppercase = (Boolean) request.get("uppercase");
        boolean lowercase = (Boolean) request.get("lowercase");
        boolean numbers = (Boolean) request.get("numbers");
        boolean symbols = (Boolean) request.get("symbols");
        boolean excludeAmbiguous =
                (Boolean) request.get("excludeAmbiguous");

        PasswordGenerator generator =
                new PasswordGenerator.Builder()
                        .length(length)
                        .useUpper(uppercase)
                        .useLower(lowercase)
                        .useDigits(numbers)
                        .useSpecial(symbols)
                        .excludeAmbiguous(excludeAmbiguous)
                        .ensureEachCategory(true)
                        .quantity(1)
                        .build();

        String password = generator.generateOne();

        double entropy = generator.estimateEntropyBits();

        String strength =
                PasswordGenerator.entropyLabel(entropy);

        return Map.of(
                "password", password,
                "strength", strength,
                "entropy", Math.round(entropy * 100.0) / 100.0
        );
    }
}

