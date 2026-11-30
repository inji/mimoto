package io.mosip.mimoto.model;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CredentialDisplayStatusTest {

    @Test
    void should_mapKeysToEnumValues() {
        assertEquals(CredentialDisplayStatus.VALID, CredentialDisplayStatus.fromKey("valid"));
        assertEquals(CredentialDisplayStatus.REVOKED, CredentialDisplayStatus.fromKey("Revoked"));
        assertEquals(CredentialDisplayStatus.SUSPENDED, CredentialDisplayStatus.fromKey("suspended"));
        assertEquals(CredentialDisplayStatus.EXPIRED, CredentialDisplayStatus.fromKey("EXPIRED"));
        assertEquals(CredentialDisplayStatus.PENDING, CredentialDisplayStatus.fromKey("pending"));
    }

    @Test
    void should_fallBackToValidForUnknownOrBlankKeys() {
        assertEquals(CredentialDisplayStatus.VALID, CredentialDisplayStatus.fromKey(null));
        assertEquals(CredentialDisplayStatus.VALID, CredentialDisplayStatus.fromKey(" "));
        assertEquals(CredentialDisplayStatus.VALID, CredentialDisplayStatus.fromKey("unknown"));
    }

    @Test
    void should_exposeLowercaseKey() {
        assertEquals("revoked", CredentialDisplayStatus.REVOKED.key());
        assertEquals("valid", CredentialDisplayStatus.VALID.key());
    }

    @Test
    void should_exposeConsistentEnglishLabels() {
        assertEquals("Revoked", CredentialDisplayStatus.REVOKED.englishLabel());
        assertEquals("Suspended", CredentialDisplayStatus.SUSPENDED.englishLabel());
        assertEquals("Expired", CredentialDisplayStatus.EXPIRED.englishLabel());
        assertEquals("Pending", CredentialDisplayStatus.PENDING.englishLabel());
        assertEquals("Valid", CredentialDisplayStatus.VALID.englishLabel());
    }
}
