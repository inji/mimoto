package io.mosip.mimoto.dto.mimoto;

import io.mosip.mimoto.model.CredentialDisplayStatus;
import io.mosip.mimoto.model.CredentialStatusCheck;
import lombok.Value;

import java.util.List;

@Value
public class PdfCredentialStatus {
    List<CredentialStatusCheck> statusChecks;
    Boolean expired;
    boolean statusChecked;

    public static PdfCredentialStatus of(List<CredentialStatusCheck> statusChecks, Boolean expired) {
        return of(statusChecks, expired, true);
    }

    public static PdfCredentialStatus of(List<CredentialStatusCheck> statusChecks, Boolean expired, boolean statusChecked) {
        return new PdfCredentialStatus(statusChecks == null ? List.of() : statusChecks, expired, statusChecked);
    }

    public CredentialDisplayStatus status() {
        if (hasInvalidPurpose("revocation")) {
            return CredentialDisplayStatus.REVOKED;
        }
        if (hasInvalidPurpose("suspension")) {
            return CredentialDisplayStatus.SUSPENDED;
        }
        if (Boolean.TRUE.equals(expired)) {
            return CredentialDisplayStatus.EXPIRED;
        }
        if (!statusChecked) {
            return CredentialDisplayStatus.PENDING;
        }
        return CredentialDisplayStatus.VALID;
    }

    public String statusKey() {
        return status().key();
    }

    public String displayValue() {
        return status().label();
    }

    private boolean hasInvalidPurpose(String purpose) {
        return statusChecks != null && statusChecks.stream()
                .anyMatch(check -> purpose.equalsIgnoreCase(check.getPurpose()) && !check.isValid());
    }
}
