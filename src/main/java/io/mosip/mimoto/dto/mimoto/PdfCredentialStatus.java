package io.mosip.mimoto.dto.mimoto;

import io.mosip.mimoto.model.CredentialDisplayStatus;
import io.mosip.mimoto.model.CredentialStatusCheck;
import lombok.Value;

import java.util.List;

@Value
public class PdfCredentialStatus {
    List<CredentialStatusCheck> statusChecks;
    Boolean expired;

    public static PdfCredentialStatus of(List<CredentialStatusCheck> statusChecks, Boolean expired) {
        return new PdfCredentialStatus(statusChecks == null ? List.of() : statusChecks, expired);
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
        return CredentialDisplayStatus.VALID;
    }

    public String statusKey() {
        return status().key();
    }

    public String displayValue() {
        return status().englishLabel();
    }

    private boolean hasInvalidPurpose(String purpose) {
        return statusChecks != null && statusChecks.stream()
                .anyMatch(check -> purpose.equalsIgnoreCase(check.getPurpose()) && !check.isValid());
    }
}
