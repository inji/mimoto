package io.mosip.mimoto.dto.mimoto;

import io.mosip.mimoto.model.CredentialDisplayStatus;
import io.mosip.mimoto.model.CredentialStatusCheck;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class PdfCredentialStatusTest {

    @Test
    void statusIsPendingWhenNeverChecked() {
        assertEquals(CredentialDisplayStatus.PENDING, PdfCredentialStatus.of(null, false, false).status());
        assertEquals(CredentialDisplayStatus.PENDING, PdfCredentialStatus.of(List.of(), false, false).status());
    }

    @Test
    void statusIsValidWhenCheckedAndNoInvalidPurpose() {
        assertEquals(
                CredentialDisplayStatus.VALID,
                PdfCredentialStatus.of(List.of(new CredentialStatusCheck("revocation", true)), false, true).status());
    }

    @Test
    void expiredTakesPrecedenceOverPending() {
        assertEquals(CredentialDisplayStatus.EXPIRED, PdfCredentialStatus.of(List.of(), true, false).status());
    }

    @Test
    void revokedTakesPrecedenceOverPending() {
        assertEquals(
                CredentialDisplayStatus.REVOKED,
                PdfCredentialStatus.of(List.of(new CredentialStatusCheck("revocation", false)), false, false).status());
    }
}
