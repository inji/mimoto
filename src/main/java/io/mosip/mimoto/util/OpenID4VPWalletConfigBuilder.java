package io.mosip.mimoto.util;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.mosip.openID4VP.authorizationRequest.LdpVpFormatSupported;
import io.mosip.openID4VP.authorizationRequest.MsoMdocVpFormatSupported;
import io.mosip.openID4VP.authorizationRequest.SdJwtVpFormatSupported;
import io.mosip.openID4VP.authorizationRequest.VPFormatSupported;
import io.mosip.openID4VP.authorizationRequest.Verifier;
import io.mosip.openID4VP.authorizationRequest.WalletConfig;
import io.mosip.openID4VP.constants.ClientIdPrefix;
import io.mosip.openID4VP.constants.EncryptionAlgorithm;
import io.mosip.openID4VP.constants.EncryptionMethod;
import io.mosip.openID4VP.constants.ProofType;
import io.mosip.openID4VP.constants.ResponseType;
import io.mosip.openID4VP.constants.SignatureAlgorithm;
import io.mosip.openID4VP.constants.VPFormatType;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Function;

/**
 * Builds the OpenID4VP {@link WalletConfig} from the shared inji config properties, the same way the mobile
 * wallet does:
 * <ul>
 *   <li>{@code mosip.inji.openid4vpWalletConfig} - JSON (snake_case keys) overriding the library defaults</li>
 *   <li>{@code mosip.inji.openid4vpVerifierTrustAnchors} - JSON array of base64 DER CA certs for x509_hash</li>
 * </ul>
 * Trusted verifiers and the client validation flag are decided per request by mimoto, not by this config.
 */
@Slf4j
public final class OpenID4VPWalletConfigBuilder {

    public static final String WALLET_CONFIG_KEY = "openid4vpWalletConfig";
    public static final String VERIFIER_TRUST_ANCHORS_KEY = "openid4vpVerifierTrustAnchors";

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final List<String> SUPPORTED_VP_FORMATS =
            List.of("ldp_vc", "mso_mdoc", "vc+sd-jwt", "dc+sd-jwt");

    private OpenID4VPWalletConfigBuilder() {
    }

    public static WalletConfig build(Map<String, String> injiConfig, List<Verifier> trustedVerifiers,
                                     boolean validateTrustedVerifier) {
        // Case-insensitive lookup: environment variables (e.g. MOSIP_INJI_OPENID4VPWALLETCONFIG) bind lower-cased keys
        Map<String, String> config = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        if (injiConfig != null) {
            config.putAll(injiConfig);
        }
        WalletConfig defaults = new WalletConfig();
        JsonNode walletConfig = readJson(config.get(WALLET_CONFIG_KEY), WALLET_CONFIG_KEY);
        List<Verifier> verifiers = trustedVerifiers != null ? trustedVerifiers : List.of();
        List<String> trustAnchors = parseTrustAnchors(config.get(VERIFIER_TRUST_ANCHORS_KEY));

        if (walletConfig == null || !walletConfig.isObject()) {
            // No (valid) wallet config: use the library defaults
            return new WalletConfig(
                    defaults.getVpFormatsSupported(),
                    defaults.getClientIdPrefixesSupported(),
                    defaults.getRequestObjectSigningAlgValuesSupported(),
                    defaults.getAuthorizationEncryptionAlgValuesSupported(),
                    defaults.getAuthorizationEncryptionEncValuesSupported(),
                    defaults.getResponseTypesSupported(),
                    defaults.isPresentationDefinitionUriSupported(),
                    verifiers,
                    validateTrustedVerifier,
                    trustAnchors);
        }

        // Same fallbacks as the mobile wallet: prefixes, response types and vp formats fall back to the library
        // defaults when missing; signing and encryption lists are passed as null when missing.
        Map<VPFormatType, VPFormatSupported> vpFormats = parseVpFormatsSupported(walletConfig);
        List<ClientIdPrefix> clientIdPrefixes =
                enumList(walletConfig, "client_id_prefixes_supported", ClientIdPrefix.Companion::fromValue);
        List<ResponseType> responseTypes =
                enumList(walletConfig, "response_types_supported", ResponseType.Companion::fromValue);

        return new WalletConfig(
                vpFormats.isEmpty() ? defaults.getVpFormatsSupported() : vpFormats,
                clientIdPrefixes != null ? clientIdPrefixes : defaults.getClientIdPrefixesSupported(),
                enumList(walletConfig, "request_object_signing_alg_values_supported",
                        SignatureAlgorithm.Companion::fromValue),
                enumList(walletConfig, "authorization_encryption_alg_values_supported",
                        EncryptionAlgorithm.Companion::fromValue),
                enumList(walletConfig, "authorization_encryption_enc_values_supported",
                        EncryptionMethod.Companion::fromValue),
                responseTypes != null ? responseTypes : defaults.getResponseTypesSupported(),
                booleanOrDefault(walletConfig, "presentation_definition_uri_supported", true),
                verifiers,
                validateTrustedVerifier,
                trustAnchors);
    }

    private static Map<VPFormatType, VPFormatSupported> parseVpFormatsSupported(JsonNode walletConfig) {
        Map<VPFormatType, VPFormatSupported> result = new LinkedHashMap<>();
        JsonNode formats = walletConfig.get("vp_formats_supported");
        if (formats == null || !formats.isObject()) {
            return result;
        }
        for (String key : SUPPORTED_VP_FORMATS) {
            JsonNode format = formats.get(key);
            VPFormatType type = VPFormatType.Companion.fromValue(key);
            if (format == null || !format.isObject() || type == null) {
                continue;
            }
            switch (type) {
                case LDP_VC -> result.put(type, new LdpVpFormatSupported(
                        enumList(format, "proof_type_values", ProofType.Companion::fromValue),
                        stringList(format, "cryptosuite_values")));
                case MSO_MDOC -> result.put(type, new MsoMdocVpFormatSupported(
                        intList(format, "issuerauth_alg_values"),
                        intList(format, "deviceauth_alg_values")));
                case VC_SD_JWT, DC_SD_JWT -> result.put(type, new SdJwtVpFormatSupported(
                        stringList(format, "sd-jwt_alg_values"),
                        stringList(format, "kb-jwt_alg_values")));
                default -> {
                    // other format types are not configurable
                }
            }
        }
        return result;
    }

    /**
     * Parses a JSON array of base64 DER certificates. A missing, malformed or non-string-array value is treated
     * as "no trust anchors", like the mobile wallet.
     */
    private static List<String> parseTrustAnchors(String json) {
        JsonNode node = readJson(json, VERIFIER_TRUST_ANCHORS_KEY);
        if (node == null) {
            return List.of();
        }
        if (!node.isArray()) {
            log.warn("{} must be a JSON array of strings; ignoring it", VERIFIER_TRUST_ANCHORS_KEY);
            return List.of();
        }
        List<String> anchors = new ArrayList<>();
        for (JsonNode element : node) {
            if (!element.isTextual()) {
                log.warn("{} must contain only strings; ignoring it", VERIFIER_TRUST_ANCHORS_KEY);
                return List.of();
            }
            anchors.add(element.asText());
        }
        return anchors;
    }

    private static JsonNode readJson(String json, String propertyName) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return OBJECT_MAPPER.readTree(json);
        } catch (Exception e) {
            log.warn("Could not parse {} as JSON, ignoring it: {}", propertyName, e.getMessage());
            return null;
        }
    }

    /** Returns null when the key is missing, so callers decide the fallback. Unknown values are skipped. */
    private static <T> List<T> enumList(JsonNode parent, String key, Function<String, T> converter) {
        JsonNode node = parent.get(key);
        if (node == null || node.isNull()) {
            return null;
        }
        if (!node.isArray()) {
            log.warn("Wallet config key {} must be an array; ignoring it", key);
            return null;
        }
        List<T> values = new ArrayList<>();
        for (JsonNode element : node) {
            T value = converter.apply(element.asText());
            if (value == null) {
                log.warn("Skipping unknown value '{}' in wallet config key {}", element.asText(), key);
            } else {
                values.add(value);
            }
        }
        return values;
    }

    private static List<String> stringList(JsonNode parent, String key) {
        JsonNode node = parent.get(key);
        if (node == null || !node.isArray()) {
            return null;
        }
        List<String> values = new ArrayList<>();
        node.forEach(element -> values.add(element.asText()));
        return values;
    }

    private static List<Integer> intList(JsonNode parent, String key) {
        JsonNode node = parent.get(key);
        if (node == null || !node.isArray()) {
            return null;
        }
        List<Integer> values = new ArrayList<>();
        node.forEach(element -> values.add(element.asInt()));
        return values;
    }

    private static boolean booleanOrDefault(JsonNode parent, String key, boolean defaultValue) {
        JsonNode node = parent.get(key);
        return node != null && node.isBoolean() ? node.asBoolean() : defaultValue;
    }
}
