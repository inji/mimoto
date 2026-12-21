package io.mosip.mimoto.dto.mimoto;

import io.mosip.mimoto.model.CredentialStatusCheck;
import lombok.Getter;

import java.util.List;

@Getter
public class CredentialVerificationResult {
    private final List<CredentialStatusCheck> statusChecks;
    private final boolean expired;
    /** True when verify completed successfully (including no status pointer). False when status list check failed. */
    private final boolean statusChecked;

    public CredentialVerificationResult(List<CredentialStatusCheck> statusChecks, boolean expired) {
        this(statusChecks, expired, true);
    }

    public CredentialVerificationResult(List<CredentialStatusCheck> statusChecks, boolean expired, boolean statusChecked) {
        this.statusChecks = statusChecks;
        this.expired = expired;
        this.statusChecked = statusChecked;
    }
}
