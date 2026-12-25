package com.securepass.securepass.service;

import java.awt.HeadlessException;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/**
 * Enhanced PasswordGenerator demonstrating:
 * - Builder pattern
 * - SecureRandom singleton with fallback
 * - Enums for character categories
 * - Guarantee at least one char per selected category
 * - Exclude ambiguous characters option
 * - Entropy estimation and simple strength label
 * - Concurrent generation of multiple passwords
 * - Optional clipboard copy and file output (NIO)
 */
public final class PasswordGenerator {

    private static final Logger LOGGER = Logger.getLogger(PasswordGenerator.class.getName());

    private static final String UPPER_CHARS   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String LOWER_CHARS   = "abcdefghijklmnopqrstuvwxyz";
    private static final String DIGIT_CHARS   = "0123456789";
    private static final String SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:'\".,<>?";

    // characters that are commonly considered ambiguous
    private static final String AMBIGUOUS = "Il1O0";

    // secure random singleton
    private static final SecureRandom RNG = createSecureRandom();

    private final int length;
    private final boolean useUpper;
    private final boolean useLower;
    private final boolean useDigits;
    private final boolean useSpecial;
    private final boolean excludeAmbiguous;
    private final boolean ensureEachCategory;
    private final int quantity; // how many passwords to produce
    private final boolean copyToClipboard;
    private final Path outputFile; // can be null

    private PasswordGenerator(Builder b) {
        this.length = b.length;
        this.useUpper = b.useUpper;
        this.useLower = b.useLower;
        this.useDigits = b.useDigits;
        this.useSpecial = b.useSpecial;
        this.excludeAmbiguous = b.excludeAmbiguous;
        this.ensureEachCategory = b.ensureEachCategory;
        this.quantity = b.quantity;
        this.copyToClipboard = b.copyToClipboard;
        this.outputFile = b.outputFile;
    }

    private static SecureRandom createSecureRandom() {
        try {
            return SecureRandom.getInstanceStrong();
        } catch (NoSuchAlgorithmException e) {
            LOGGER.log(Level.WARNING, "getInstanceStrong() not available; using default SecureRandom", e);
            return new SecureRandom();
        }
    }

    /**
     * Character categories as enum to centralize sets and filtering logic.
     */
    private enum Category {
        UPPER(UPPER_CHARS),
        LOWER(LOWER_CHARS),
        DIGIT(DIGIT_CHARS),
        SPECIAL(SPECIAL_CHARS);

        private final String chars;

        Category(String chars) { this.chars = chars; }

        /**
         * Return the characters for this category, optionally excluding ambiguous characters.
         */
        String chars(boolean excludeAmbiguous) {
            if (!excludeAmbiguous) return chars;
            return chars.replaceAll("[" + AMBIGUOUS + "]", "");
        }
    }

    /**
     * Builder (fluent) to configure the generator.
     */
    public static class Builder {
        private int length = 12;
        private boolean useUpper = true;
        private boolean useLower = true;
        private boolean useDigits = true;
        private boolean useSpecial = true;
        private boolean excludeAmbiguous = false;
        private boolean ensureEachCategory = true;
        private int quantity = 1;
        private boolean copyToClipboard = false;
        private Path outputFile = null;

        public Builder length(int length) { this.length = length; return this; }
        public Builder useUpper(boolean v) { this.useUpper = v; return this; }
        public Builder useLower(boolean v) { this.useLower = v; return this; }
        public Builder useDigits(boolean v) { this.useDigits = v; return this; }
        public Builder useSpecial(boolean v) { this.useSpecial = v; return this; }
        public Builder excludeAmbiguous(boolean v) { this.excludeAmbiguous = v; return this; }
        public Builder ensureEachCategory(boolean v) { this.ensureEachCategory = v; return this; }
        public Builder quantity(int q) { this.quantity = q; return this; }
        public Builder copyToClipboard(boolean v) { this.copyToClipboard = v; return this; }
        public Builder outputFile(Path p) { this.outputFile = p; return this; }

        public PasswordGenerator build() {
            if (length <= 0) throw new IllegalArgumentException("Password length must be > 0");
            if (!useUpper && !useLower && !useDigits && !useSpecial) {
                throw new IllegalArgumentException("At least one character type must be selected");
            }
            if (quantity <= 0) throw new IllegalArgumentException("Quantity must be >= 1");
            return new PasswordGenerator(this);
        }
    }

    /**
     * Generate the requested number of passwords.
     */
    public List<String> generatePasswords() {
        // Use parallel stream to generate multiple passwords efficiently.
        List<String> result = IntStream.range(0, quantity)
                .parallel()
                .mapToObj(i -> generateOne())
                .collect(Collectors.toList());

        if (outputFile != null) {
            try {
                Files.write(outputFile, result, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
                LOGGER.info("Wrote " + result.size() + " passwords to " + outputFile);
            } catch (IOException e) {
                LOGGER.log(Level.WARNING, "Failed to write passwords to file: " + outputFile, e);
            }
        }

        if (copyToClipboard && !result.isEmpty()) {
            try {
                copyToClipboard(result.get(0)); // copy the first password
                LOGGER.info("Copied first password to clipboard (if environment supports clipboard).");
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "Failed to copy to clipboard", e);
            }
        }

        return result;
    }

    /**
     * Generate a single password according to configuration.
     */
    public String generateOne() {
        // Collect selected categories
        List<Category> selected = new ArrayList<>();
        if (useUpper) selected.add(Category.UPPER);
        if (useLower) selected.add(Category.LOWER);
        if (useDigits) selected.add(Category.DIGIT);
        if (useSpecial) selected.add(Category.SPECIAL);

        // Build per-category strings (with ambiguous removal if requested)
        List<String> perCat = selected.stream()
                .map(c -> c.chars(excludeAmbiguous))
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toList());

        if (perCat.isEmpty()) {
            throw new IllegalStateException("No characters available after filters (maybe excluded ambiguous left no chars).");
        }

        if (ensureEachCategory && length < perCat.size()) {
            throw new IllegalArgumentException("Length too small to include at least one char from each selected category.");
        }

        // Combined allowed characters
        String combined = perCat.stream().collect(Collectors.joining());

        // Ensure at least one char from each chosen category (if requested)
        List<Character> pwdChars = new ArrayList<>(length);
        if (ensureEachCategory) {
            for (String s : perCat) {
                char c = s.charAt(RNG.nextInt(s.length()));
                pwdChars.add(c);
            }
        }

        // Fill the rest
        int remaining = length - pwdChars.size();
        for (int i = 0; i < remaining; i++) {
            char c = combined.charAt(RNG.nextInt(combined.length()));
            pwdChars.add(c);
        }

        // Shuffle securely to remove predictable positions
        Collections.shuffle(pwdChars, RNG);

        StringBuilder sb = new StringBuilder(length);
        for (char c : pwdChars) sb.append(c);
        return sb.toString();
    }

    /**
     * Estimate bits of entropy for a password length + character set size.
     */
    public double estimateEntropyBits() {
        int charsetSize = 0;
        if (useUpper) charsetSize += Category.UPPER.chars(excludeAmbiguous).length();
        if (useLower) charsetSize += Category.LOWER.chars(excludeAmbiguous).length();
        if (useDigits) charsetSize += Category.DIGIT.chars(excludeAmbiguous).length();
        if (useSpecial) charsetSize += Category.SPECIAL.chars(excludeAmbiguous).length();
        if (charsetSize <= 0) return 0.0;
        double bitsPerChar = Math.log(charsetSize) / Math.log(2);
        return bitsPerChar * length;
    }

    public static String entropyLabel(double bits) {
        if (bits < 28) return "Very weak";
        if (bits < 36) return "Weak";
        if (bits < 60) return "Reasonable";
        if (bits < 128) return "Strong";
        return "Very strong";
    }

    private static void copyToClipboard(String text) {
        Objects.requireNonNull(text);
        try {
            Toolkit toolkit = Toolkit.getDefaultToolkit();
            StringSelection selection = new StringSelection(text);
            toolkit.getSystemClipboard().setContents(selection, null);
        } catch (HeadlessException he) {
            throw new UnsupportedOperationException("Clipboard not available in headless environment", he);
        }
    }

    // ---------- Demo main ----------
    public static void main(String[] args) {
        // Example: build a generator to produce 5 passwords, 16 chars long, guarantee at least one of each selected category,
        // exclude ambiguous characters, write to passwords.txt but do not copy to clipboard.
        PasswordGenerator generator = new PasswordGenerator.Builder()
                .length(16)
                .useUpper(true)
                .useLower(true)
                .useDigits(true)
                .useSpecial(true)
                .excludeAmbiguous(true)
                .ensureEachCategory(true)
                .quantity(5)
                // .copyToClipboard(true) // optionally enable
                .outputFile(Path.of("passwords.txt"))
                .build();

        List<String> passwords = generator.generatePasswords();
        double entropy = generator.estimateEntropyBits();

        System.out.println("Generated " + passwords.size() + " passwords (length=" + generator.length + ")");
        System.out.println("Estimated entropy (bits): " + String.format("%.2f", entropy) +
                " -> " + PasswordGenerator.entropyLabel(entropy));
        System.out.println();

        for (int i = 0; i < passwords.size(); i++) {
            System.out.println((i + 1) + ": " + passwords.get(i));
        }

        System.out.println("\nTip: open 'passwords.txt' to see the saved list (if outputFile was set).");
    }
}

