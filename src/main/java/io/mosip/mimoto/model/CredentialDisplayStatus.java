package io.mosip.mimoto.model;

import java.util.Locale;

/**
 * Display status used for credential PDF/SVG rendering.
 */
public enum CredentialDisplayStatus {
    VALID("Valid"),
    REVOKED("Revoked"),
    SUSPENDED("Suspended"),
    EXPIRED("Expired"),
    PENDING("Pending");

    private final String label;

    CredentialDisplayStatus(String label) {
        this.label = label;
    }

    public String key() {
        return name().toLowerCase(Locale.ROOT);
    }

    public String label() {
        return label;
    }

    public static CredentialDisplayStatus fromKey(String statusKey) {
        if (statusKey == null || statusKey.isBlank()) {
            return VALID;
        }
        try {
            return CredentialDisplayStatus.valueOf(statusKey.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            return VALID;
        }
    }
}
