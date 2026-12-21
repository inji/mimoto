package io.mosip.mimoto.util.mdoc;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class MdocTemplateResolverTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void resolveTemplateUrlBuildsAbsoluteUrlForMappedDocType() {
        MdocTemplateResolver resolver = new MdocTemplateResolver(
                "https://inji.github.io/inji-config/mdoc",
                "{\"org.iso.18013.5.1.mDL\":\"org.iso.18013.5.1.mDL.svg\"}",
                objectMapper);

        Optional<String> url = resolver.resolveTemplateUrl("org.iso.18013.5.1.mDL");

        assertEquals(
                Optional.of("https://inji.github.io/inji-config/mdoc/org.iso.18013.5.1.mDL.svg"),
                url);
        assertTrue(resolver.isConfigured());
    }

    @Test
    void resolveTemplateUrlReturnsEmptyForUnknownDocType() {
        MdocTemplateResolver resolver = new MdocTemplateResolver(
                "https://inji.github.io/inji-config/mdoc/",
                "{\"org.iso.18013.5.1.mDL\":\"org.iso.18013.5.1.mDL.svg\"}",
                objectMapper);

        assertTrue(resolver.resolveTemplateUrl("org.example.unknown").isEmpty());
        assertTrue(resolver.resolveTemplateUrl(
                "org.iso.18013.5.1.mDL_metaattrs_missing_signing_alg").isEmpty());
    }

    @Test
    void resolveTemplateUrlReturnsEmptyWhenConfigMissing() {
        MdocTemplateResolver resolver = new MdocTemplateResolver("", "", objectMapper);
        assertFalse(resolver.isConfigured());
        assertTrue(resolver.resolveTemplateUrl("org.iso.18013.5.1.mDL").isEmpty());
    }

    @Test
    void resolveTemplateUrlReturnsEmptyWhenTemplatesJsonInvalid() {
        MdocTemplateResolver resolver = new MdocTemplateResolver(
                "https://example.com/mdoc/",
                "{not json",
                objectMapper);

        assertFalse(resolver.isConfigured());
        assertTrue(resolver.resolveTemplateUrl("org.iso.18013.5.1.mDL").isEmpty());
    }
}
