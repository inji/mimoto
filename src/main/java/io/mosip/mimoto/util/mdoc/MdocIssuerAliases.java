package io.mosip.mimoto.util.mdoc;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Fills claim names templates read from names issuers actually send.
 * Port of inji-wallet {@code MdocIssuerAliases.ts}.
 */
public final class MdocIssuerAliases {

    private static final String PHOTO_ID = "org.iso.23220.photoID.1";
    private static final String ISO_23220 = "org.iso.23220.1";
    private static final String MDL = "org.iso.18013.5.1";
    private static final String VEHICLE = "org.iso.7367.1";
    private static final String PID = "eu.europa.ec.eudi.pid.1";
    private static final String MISSING = "-";

    private static final List<List<String>> NAMESPACE_SPELLINGS = List.of(
            List.of(PHOTO_ID, "org.iso.23220.photoid.1")
    );

    private static final List<SynonymGroup> ELEMENT_SYNONYMS = List.of(
            new SynonymGroup(ISO_23220, List.of("family_name_unicode", "family_name", "family_name_latin1")),
            new SynonymGroup(ISO_23220, List.of("given_name_unicode", "given_name", "given_name_latin1")),
            new SynonymGroup(ISO_23220, List.of("issuing_authority_unicode", "issuing_authority", "issuing_authority_latin1")),
            new SynonymGroup(ISO_23220, List.of("resident_address_unicode", "resident_address")),
            new SynonymGroup(ISO_23220, List.of("birthplace", "birth_place"))
    );

    private static final List<ClaimFallback> CLAIM_FALLBACKS = List.of(
            new ClaimFallback(loc(MDL, "un_distinguishing_sign"), List.of(loc(MDL, "issuing_country"))),
            new ClaimFallback(loc(VEHICLE, "un_distinguishing_sign"),
                    List.of(loc(VEHICLE, "issuing_country"), loc(ISO_23220, "issuing_country"))),
            new ClaimFallback(loc(ISO_23220, "expiry_date"), List.of(loc(VEHICLE, "expiry_date"))),
            new ClaimFallback(loc(ISO_23220, "issuing_country"),
                    List.of(loc(VEHICLE, "issuing_country"), loc(PID, "issuing_country"))),
            new ClaimFallback(loc(ISO_23220, "family_name_unicode"), List.of(loc(PID, "family_name"))),
            new ClaimFallback(loc(ISO_23220, "given_name_unicode"), List.of(loc(PID, "given_name"))),
            new ClaimFallback(loc(ISO_23220, "birth_date"), List.of(loc(PID, "birth_date"))),
            new ClaimFallback(loc(ISO_23220, "issue_date"), List.of(loc(PID, "issuance_date"))),
            new ClaimFallback(loc(ISO_23220, "expiry_date"), List.of(loc(PID, "expiry_date"))),
            new ClaimFallback(loc(ISO_23220, "issuing_authority_unicode"), List.of(loc(PID, "issuing_authority"))),
            new ClaimFallback(loc(ISO_23220, "nationality"), List.of(loc(PID, "nationality"))),
            new ClaimFallback(loc(ISO_23220, "birthplace"),
                    List.of(loc(PID, "birth_place"), loc(PID, "place_of_birth"))),
            new ClaimFallback(loc(ISO_23220, "document_number"), List.of(loc(PID, "document_number"))),
            new ClaimFallback(loc(PHOTO_ID, "person_id"), List.of(loc(PID, "personal_administrative_number")))
    );

    private static final List<PortraitFallback> PORTRAIT_FALLBACKS = List.of(
            new PortraitFallback(ISO_23220, List.of(PID))
    );

    private MdocIssuerAliases() {
    }

    public static void applyIssuerAliases(
            Map<String, Map<String, Object>> claims,
            Map<String, String> portraits) {
        copyAlternativeNamespaces(claims, portraits);
        applyClaimFallbacks(claims);
        applyElementSynonyms(claims);
        applyPortraitFallbacks(portraits);
    }

    private static void copyAlternativeNamespaces(
            Map<String, Map<String, Object>> claims,
            Map<String, String> portraits) {
        for (List<String> spellings : NAMESPACE_SPELLINGS) {
            String templateNamespace = spellings.get(0);
            for (int i = 1; i < spellings.size(); i++) {
                String spelling = spellings.get(i);
                Map<String, Object> sourceClaims = claims.get(spelling);
                if (sourceClaims == null) {
                    continue;
                }
                for (Map.Entry<String, Object> entry : sourceClaims.entrySet()) {
                    fillIfMissing(claims, templateNamespace, entry.getKey(), entry.getValue());
                }
                if (portraits.containsKey(spelling) && !portraits.containsKey(templateNamespace)) {
                    portraits.put(templateNamespace, portraits.get(spelling));
                }
            }
        }
    }

    private static void applyClaimFallbacks(Map<String, Map<String, Object>> claims) {
        for (ClaimFallback fallback : CLAIM_FALLBACKS) {
            if (hasValue(readClaim(claims, fallback.target()))) {
                continue;
            }
            Object value = null;
            for (ClaimLocation source : fallback.sources()) {
                Object candidate = readClaim(claims, source);
                if (hasValue(candidate)) {
                    value = candidate;
                    break;
                }
            }
            if (value != null) {
                fillIfMissing(claims, fallback.target().namespace(), fallback.target().element(), joinAsText(value));
            }
        }
    }

    private static void applyElementSynonyms(Map<String, Map<String, Object>> claims) {
        for (SynonymGroup group : ELEMENT_SYNONYMS) {
            Map<String, Object> namespaceClaims = claims.get(group.namespace());
            if (namespaceClaims == null) {
                continue;
            }
            String sent = null;
            for (String name : group.synonyms()) {
                if (hasValue(namespaceClaims.get(name))) {
                    sent = name;
                    break;
                }
            }
            if (sent == null) {
                continue;
            }
            Object value = namespaceClaims.get(sent);
            for (String name : group.synonyms()) {
                fillIfMissing(claims, group.namespace(), name, value);
            }
        }
    }

    private static void applyPortraitFallbacks(Map<String, String> portraits) {
        for (PortraitFallback fallback : PORTRAIT_FALLBACKS) {
            if (hasPortrait(portraits.get(fallback.namespace()))) {
                continue;
            }
            for (String source : fallback.sources()) {
                if (hasPortrait(portraits.get(source))) {
                    portraits.put(fallback.namespace(), portraits.get(source));
                    break;
                }
            }
        }
    }

    private static Object joinAsText(Object value) {
        if (!(value instanceof Map<?, ?> || value instanceof List<?>)) {
            return value;
        }
        List<?> parts = value instanceof List<?> list
                ? list
                : new ArrayList<>(((Map<?, ?>) value).values());
        List<String> texts = new ArrayList<>();
        for (Object part : parts) {
            if (part instanceof String text && !MISSING.equals(text)) {
                texts.add(text);
            }
        }
        boolean canJoin = value instanceof List<?>
                ? texts.size() == parts.size() && !texts.isEmpty()
                : !texts.isEmpty();
        return canJoin ? String.join(", ", texts) : value;
    }

    private static Object readClaim(Map<String, Map<String, Object>> claims, ClaimLocation location) {
        Map<String, Object> namespaceClaims = claims.get(location.namespace());
        return namespaceClaims == null ? null : namespaceClaims.get(location.element());
    }

    private static void fillIfMissing(
            Map<String, Map<String, Object>> claims,
            String namespace,
            String element,
            Object value) {
        Map<String, Object> namespaceClaims = claims.computeIfAbsent(namespace, key -> new LinkedHashMap<>());
        if (!hasValue(namespaceClaims.get(element))) {
            namespaceClaims.put(element, value);
        }
    }

    private static boolean hasValue(Object value) {
        return value != null && !MISSING.equals(value);
    }

    private static boolean hasPortrait(String portrait) {
        return portrait != null && !portrait.isBlank() && !MdocImages.EMPTY_IMAGE.equals(portrait);
    }

    private static ClaimLocation loc(String namespace, String element) {
        return new ClaimLocation(namespace, element);
    }

    private record ClaimLocation(String namespace, String element) {
    }

    private record SynonymGroup(String namespace, List<String> synonyms) {
    }

    private record ClaimFallback(ClaimLocation target, List<ClaimLocation> sources) {
    }

    private record PortraitFallback(String namespace, List<String> sources) {
    }
}
