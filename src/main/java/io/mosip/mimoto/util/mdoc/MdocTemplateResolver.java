package io.mosip.mimoto.util.mdoc;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.Map;
import java.util.Optional;

/**
 * Resolves hosted SVG Mustache template URLs for mdoc docTypes.
 * Config comes from {@code mosip.inji.mdocTemplateBaseUrl} and {@code mosip.inji.mdocTemplates}.
 */
@Slf4j
@Component
public class MdocTemplateResolver {

    private final String baseUrl;
    private final Map<String, String> templateFileByDocType;

    public MdocTemplateResolver(
            @Value("${mosip.inji.mdocTemplateBaseUrl:}") String baseUrl,
            @Value("${mosip.inji.mdocTemplates:}") String templatesJson,
            ObjectMapper objectMapper) {
        this.baseUrl = baseUrl != null ? baseUrl.trim() : "";
        this.templateFileByDocType = parseTemplateMapping(templatesJson, objectMapper);
    }

    /**
     * @return absolute template URL when base URL and a mapping exist for the docType
     */
    public Optional<String> resolveTemplateUrl(String docType) {
        if (!StringUtils.hasText(baseUrl) || templateFileByDocType.isEmpty()) {
            return Optional.empty();
        }
        if (!StringUtils.hasText(docType)) {
            return Optional.empty();
        }
        String fileName = templateFileByDocType.get(docType);
        if (!StringUtils.hasText(fileName)) {
            return Optional.empty();
        }
        String folder = baseUrl.endsWith("/") ? baseUrl : baseUrl + "/";
        return Optional.of(folder + fileName);
    }

    public boolean isConfigured() {
        return StringUtils.hasText(baseUrl) && !templateFileByDocType.isEmpty();
    }

    private static Map<String, String> parseTemplateMapping(String mapping, ObjectMapper objectMapper) {
        if (!StringUtils.hasText(mapping)) {
            return Collections.emptyMap();
        }
        try {
            Map<String, String> parsed = objectMapper.readValue(mapping, new TypeReference<>() {});
            if (parsed == null || parsed.isEmpty()) {
                return Collections.emptyMap();
            }
            return Map.copyOf(parsed);
        } catch (Exception e) {
            log.warn("Failed to parse mosip.inji.mdocTemplates JSON: {}", e.getMessage());
            return Collections.emptyMap();
        }
    }
}
