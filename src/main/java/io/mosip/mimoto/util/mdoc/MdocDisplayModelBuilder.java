package io.mosip.mimoto.util.mdoc;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.mosip.mimoto.constant.LdpVcV2Constants;
import io.mosip.pixelpass.PixelPass;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Builds the InjiVcRenderer display model for mso_mdoc credentials.
 * Builds input for InjiVcRenderer Mustache SVG templates.
 * The model is not a VC and must never be stored, verified, exported, or shared as one.
 */
@Slf4j
@Component
public class MdocDisplayModelBuilder {

    private static final String MISSING = "-";
    private static final int MAX_NESTING = 16;
    private static final String ISSUER_SIGNED = "issuerSigned";
    private static final String NAME_SPACES = "nameSpaces";
    private static final String ELEMENT_IDENTIFIER = "elementIdentifier";
    private static final String ELEMENT_VALUE = "elementValue";
    private static final String DOC_TYPE = "docType";
    private static final Set<String> DATE_ELEMENTS = Set.of(
            "birth_date", "issue_date", "issuance_date", "expiry_date",
            "date_of_registration", "date_of_first_registration");

    private final ObjectMapper objectMapper;
    private final PixelPass pixelPass;
    private final MdocTemplateResolver templateResolver;

    public MdocDisplayModelBuilder(ObjectMapper objectMapper, PixelPass pixelPass, MdocTemplateResolver templateResolver) {
        this.objectMapper = objectMapper;
        this.pixelPass = pixelPass;
        this.templateResolver = templateResolver;
    }

    public Optional<String> resolveTemplateUrlForCredential(String encodedMdoc) {
        if (encodedMdoc == null || encodedMdoc.isBlank() || !templateResolver.isConfigured()) {
            return Optional.empty();
        }
        String docType = extractDocType(encodedMdoc.trim());
        return templateResolver.resolveTemplateUrl(docType);
    }

    /**
     * @return display model map ready for JSON serialization into InjiVcRenderer
     */
    public Map<String, Object> buildDisplayModel(String encodedMdoc, String templateUrl) {
        String normalizedEncodedMdoc = encodedMdoc.trim();
        Map<String, List<Map<String, Object>>> nameSpaces = decodeNameSpaces(normalizedEncodedMdoc);
        MdocImages.OriginalMdoc original = MdocImages.readOriginalMdoc(normalizedEncodedMdoc);

        Map<String, Map<String, Object>> claims = new LinkedHashMap<>();
        Map<String, String> portraits = new LinkedHashMap<>();
        Map<String, String> signatures = new LinkedHashMap<>();

        for (Map.Entry<String, List<Map<String, Object>>> entry : nameSpaces.entrySet()) {
            readNamespace(entry.getKey(), entry.getValue(), original.images(), claims, portraits, signatures);
        }

        MdocIssuerAliases.applyIssuerAliases(claims, portraits);

        Map<String, Object> displayModel = new LinkedHashMap<>();
        displayModel.put("claims", claims);
        displayModel.put(MdocImages.ImageKind.PORTRAITS.displayKey(), portraits);
        displayModel.put(MdocImages.ImageKind.SIGNATURES.displayKey(), signatures);
        displayModel.put(LdpVcV2Constants.RENDER_METHOD, List.of(Map.of(
                "type", "TemplateRenderMethod",
                LdpVcV2Constants.RENDER_SUITE, LdpVcV2Constants.SVG_MUSTACHE_RENDER_SUITE,
                LdpVcV2Constants.TEMPLATE, Map.of("id", templateUrl)
        )));
        return displayModel;
    }

    public String extractDocType(String encodedMdoc) {
        MdocImages.OriginalMdoc original = MdocImages.readOriginalMdoc(encodedMdoc);
        if (original.docType() != null && !original.docType().isBlank()) {
            return original.docType();
        }
        try {
            Object decodedMdocJson = pixelPass.toJson(encodedMdoc);
            if (decodedMdocJson == null) {
                return null;
            }
            Map<String, Object> decodedMdocMap = objectMapper.readValue(decodedMdocJson.toString(), new TypeReference<>() {});
            return readDocTypeFromDecodedJson(decodedMdocMap);
        } catch (Exception e) {
            log.warn("Could not extract mdoc docType: {}", e.getMessage());
            return null;
        }
    }

    private Map<String, List<Map<String, Object>>> decodeNameSpaces(String encodedMdoc) {
        try {
            Object decodedMdocJson = pixelPass.toJson(encodedMdoc);
            if (decodedMdocJson == null) {
                throw new IllegalArgumentException("PixelPass returned null for mdoc");
            }
            Map<String, Object> decodedMdocMap = objectMapper.readValue(decodedMdocJson.toString(), new TypeReference<>() {});
            Map<String, Object> nsHolder = issuerSignedHolder(selectDocument(decodedMdocMap));
            Object nameSpacesObj = nsHolder.get(NAME_SPACES);
            if (!(nameSpacesObj instanceof Map<?, ?> nameSpacesMap)) {
                throw new IllegalArgumentException("Mdoc display requires decoded namespaces");
            }
            Map<String, List<Map<String, Object>>> result = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : nameSpacesMap.entrySet()) {
                String namespace = String.valueOf(entry.getKey());
                if (!(entry.getValue() instanceof List<?> rawIssuerSignedItems)) {
                    throw new IllegalArgumentException("Invalid mdoc namespace elements");
                }
                List<Map<String, Object>> issuerSignedItems = new ArrayList<>();
                for (Object rawItem : rawIssuerSignedItems) {
                    if (!(rawItem instanceof Map<?, ?> issuerSignedItem)) {
                        throw new IllegalArgumentException("Invalid mdoc element identifier");
                    }
                    Map<String, Object> normalizedItem = new LinkedHashMap<>();
                    issuerSignedItem.forEach((k, v) -> normalizedItem.put(String.valueOf(k), v));
                    issuerSignedItems.add(normalizedItem);
                }
                result.put(namespace, issuerSignedItems);
            }
            return result;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Failed to decode mdoc namespaces", e);
        }
    }

    private void readNamespace(
            String namespace,
            List<Map<String, Object>> issuerSignedItems,
            MdocImages.OriginalImages originalImages,
            Map<String, Map<String, Object>> claims,
            Map<String, String> portraits,
            Map<String, String> signatures) {
        Map<String, Object> namespaceClaims = new LinkedHashMap<>();
        claims.put(namespace, namespaceClaims);
        portraits.put(namespace, MdocImages.EMPTY_IMAGE);
        signatures.put(namespace, MdocImages.EMPTY_IMAGE);

        for (Map<String, Object> issuerSignedItem : issuerSignedItems) {
            Object idObj = issuerSignedItem.get(ELEMENT_IDENTIFIER);
            if (!(idObj instanceof String elementIdentifier)) {
                throw new IllegalArgumentException("Invalid mdoc element identifier");
            }
            if (namespaceClaims.containsKey(elementIdentifier)) {
                throw new IllegalArgumentException("Duplicate mdoc element identifier");
            }
            MdocImages.ImageKind imageKind = MdocImages.ImageKind.forElement(elementIdentifier);
            if (imageKind != null) {
                byte[] originalBytes = originalImages.getImageBytes(imageKind).get(namespace);
                Object imageSource = originalBytes != null ? originalBytes : issuerSignedItem.get(ELEMENT_VALUE);
                String dataUri = MdocImages.toImageDataUri(imageSource);
                if (imageKind == MdocImages.ImageKind.PORTRAITS) {
                    portraits.put(namespace, dataUri);
                } else {
                    signatures.put(namespace, dataUri);
                }
                namespaceClaims.put(elementIdentifier, MISSING);
            } else {
                Object elementValue = unwrapMap(issuerSignedItem.get(ELEMENT_VALUE), elementIdentifier);
                namespaceClaims.put(elementIdentifier, toDisplayValue(elementValue, elementIdentifier, 0));
            }
        }
    }

    // Issuers may send a scalar as a map such as {"birth_date": <date>} (ISO/IEC TS 23220-2).
    // Unwrap only those single-value wrappers. Structured claims such as basic_vehicle_info
    // must keep their child keys for SVG templates.
    private static Object unwrapMap(Object value, String elementIdentifier) {
        if (value instanceof Map<?, ?> map && map.size() == 1
                && (map.containsKey(elementIdentifier) || DATE_ELEMENTS.contains(elementIdentifier))) {
            return map.values().iterator().next();
        }
        return value;
    }

    private Object toDisplayValue(Object value, String elementIdentifier, int depth) {
        if (depth > MAX_NESTING || value instanceof byte[]) {
            return MISSING;
        }
        if (value instanceof String text) {
            return formatText(text, elementIdentifier);
        }
        if (value instanceof Boolean bool) {
            return bool ? "Yes" : "No";
        }
        if (value instanceof Number number) {
            return String.valueOf(number);
        }
        if (value instanceof List<?> list) {
            List<Object> mapped = new ArrayList<>(list.size());
            for (Object item : list) {
                mapped.add(toDisplayValue(item, elementIdentifier, depth + 1));
            }
            return mapped;
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> fields = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                fields.put(String.valueOf(entry.getKey()),
                        toDisplayValue(entry.getValue(), String.valueOf(entry.getKey()), depth + 1));
            }
            return fields;
        }
        return MISSING;
    }

    private static String formatText(String text, String elementIdentifier) {
        String xmlSafeText = text
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&apos;");
        boolean isDateTime = DATE_ELEMENTS.contains(elementIdentifier) && text.matches("^\\d{4}-\\d{2}-\\d{2}T.*");
        return isDateTime ? xmlSafeText.substring(0, Math.min(10, xmlSafeText.length())) : xmlSafeText;
    }

    private static String readDocTypeFromDecodedJson(Map<String, Object> root) {
        Map<String, Object> document = selectDocument(root);
        Object docType = document.get(DOC_TYPE);
        if (docType != null) {
            return docType.toString();
        }
        String fromIssuerAuth = readDocTypeFromIssuerAuth(document.get("issuerAuth"));
        if (fromIssuerAuth != null) {
            return fromIssuerAuth;
        }
        Map<String, Object> issuerSigned = issuerSignedHolder(document);
        if (issuerSigned != document) {
            return readDocTypeFromIssuerAuth(issuerSigned.get("issuerAuth"));
        }
        return null;
    }

    private static String readDocTypeFromIssuerAuth(Object issuerAuth) {
        if (!(issuerAuth instanceof List<?> list)) {
            return null;
        }
        for (Object element : list) {
            if (element instanceof Map<?, ?> map && map.get(DOC_TYPE) != null) {
                return map.get(DOC_TYPE).toString();
            }
        }
        return null;
    }

    /**
     * Prefer {@code documents[0]} (DeviceResponse) when present; otherwise the root credential map.
     */
    private static Map<String, Object> selectDocument(Map<String, Object> root) {
        Object documents = root.get("documents");
        if (documents instanceof List<?> docs) {
            for (Object doc : docs) {
                if (doc instanceof Map<?, ?> docMap) {
                    Map<String, Object> selected = new LinkedHashMap<>();
                    docMap.forEach((k, v) -> selected.put(String.valueOf(k), v));
                    return selected;
                }
            }
        }
        return root;
    }

    private static Map<String, Object> issuerSignedHolder(Map<String, Object> document) {
        Object issuerSigned = document.get(ISSUER_SIGNED);
        if (issuerSigned instanceof Map<?, ?> map) {
            Map<String, Object> holder = new LinkedHashMap<>();
            map.forEach((k, v) -> holder.put(String.valueOf(k), v));
            return holder;
        }
        return document;
    }
}
