package io.mosip.mimoto.util.mdoc;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class MdocIssuerAliasesTest {

    @Test
    void applyIssuerAliasesFillsUnDistinguishingSignFromIssuingCountry() {
        Map<String, Map<String, Object>> claims = new LinkedHashMap<>();
        Map<String, Object> mdl = new LinkedHashMap<>();
        mdl.put("issuing_country", "IN");
        claims.put("org.iso.18013.5.1", mdl);
        Map<String, String> portraits = new LinkedHashMap<>();

        MdocIssuerAliases.applyIssuerAliases(claims, portraits);

        assertEquals("IN", claims.get("org.iso.18013.5.1").get("un_distinguishing_sign"));
    }

    @Test
    void applyIssuerAliasesDoesNotOverwriteIssuerValues() {
        Map<String, Map<String, Object>> claims = new LinkedHashMap<>();
        Map<String, Object> mdl = new LinkedHashMap<>();
        mdl.put("issuing_country", "IN");
        mdl.put("un_distinguishing_sign", "IND");
        claims.put("org.iso.18013.5.1", mdl);

        MdocIssuerAliases.applyIssuerAliases(claims, new LinkedHashMap<>());

        assertEquals("IND", claims.get("org.iso.18013.5.1").get("un_distinguishing_sign"));
    }

    @Test
    void applyIssuerAliasesCopiesPhotoidSpellingToPhotoID() {
        Map<String, Map<String, Object>> claims = new LinkedHashMap<>();
        Map<String, Object> lower = new LinkedHashMap<>();
        lower.put("person_id", "P-1");
        claims.put("org.iso.23220.photoid.1", lower);

        MdocIssuerAliases.applyIssuerAliases(claims, new LinkedHashMap<>());

        assertEquals("P-1", claims.get("org.iso.23220.photoID.1").get("person_id"));
    }

    @Test
    void applyIssuerAliasesCopiesPortraitWhenTargetOnlyHasEmptyImage() {
        Map<String, Map<String, Object>> claims = new LinkedHashMap<>();
        claims.put("org.iso.23220.photoid.1", new LinkedHashMap<>());
        claims.put("org.iso.23220.photoID.1", new LinkedHashMap<>());

        Map<String, String> portraits = new LinkedHashMap<>();
        portraits.put("org.iso.23220.photoid.1", "data:image/jpeg;base64,abc");
        portraits.put("org.iso.23220.photoID.1", MdocImages.EMPTY_IMAGE);

        MdocIssuerAliases.applyIssuerAliases(claims, portraits);

        assertEquals("data:image/jpeg;base64,abc", portraits.get("org.iso.23220.photoID.1"));
    }

    @Test
    void applyIssuerAliasesFallsBackPortraitFromPhotoIdToIso23220() {
        Map<String, Map<String, Object>> claims = new LinkedHashMap<>();
        claims.put("org.iso.23220.photoid.1", new LinkedHashMap<>());

        Map<String, String> portraits = new LinkedHashMap<>();
        portraits.put("org.iso.23220.photoid.1", "data:image/jpeg;base64,photo");
        portraits.put("org.iso.23220.1", MdocImages.EMPTY_IMAGE);

        MdocIssuerAliases.applyIssuerAliases(claims, portraits);

        assertEquals("data:image/jpeg;base64,photo", portraits.get("org.iso.23220.1"));
    }

    @Test
    void applyIssuerAliasesPrefersPidPortraitOverPhotoIdForIso23220() {
        Map<String, Map<String, Object>> claims = new LinkedHashMap<>();
        Map<String, String> portraits = new LinkedHashMap<>();
        portraits.put("eu.europa.ec.eudi.pid.1", "data:image/jpeg;base64,pid");
        portraits.put("org.iso.23220.photoID.1", "data:image/jpeg;base64,photo");
        portraits.put("org.iso.23220.1", MdocImages.EMPTY_IMAGE);

        MdocIssuerAliases.applyIssuerAliases(claims, portraits);

        assertEquals("data:image/jpeg;base64,pid", portraits.get("org.iso.23220.1"));
    }
}
