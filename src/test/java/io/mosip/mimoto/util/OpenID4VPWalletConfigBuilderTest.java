package io.mosip.mimoto.util;

import io.mosip.openID4VP.authorizationRequest.LdpVpFormatSupported;
import io.mosip.openID4VP.authorizationRequest.Verifier;
import io.mosip.openID4VP.authorizationRequest.WalletConfig;
import io.mosip.openID4VP.constants.ClientIdPrefix;
import io.mosip.openID4VP.constants.EncryptionAlgorithm;
import io.mosip.openID4VP.constants.EncryptionMethod;
import io.mosip.openID4VP.constants.ProofType;
import io.mosip.openID4VP.constants.ResponseType;
import io.mosip.openID4VP.constants.SignatureAlgorithm;
import io.mosip.openID4VP.constants.VPFormatType;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static io.mosip.mimoto.util.OpenID4VPWalletConfigBuilder.VERIFIER_TRUST_ANCHORS_KEY;
import static io.mosip.mimoto.util.OpenID4VPWalletConfigBuilder.WALLET_CONFIG_KEY;
import static org.junit.jupiter.api.Assertions.*;

class OpenID4VPWalletConfigBuilderTest {

    private final WalletConfig defaults = new WalletConfig();

    private WalletConfig build(Map<String, String> injiConfig) {
        return OpenID4VPWalletConfigBuilder.build(injiConfig, List.of(), true);
    }

    @Test
    void should_useLibraryDefaults_when_injiConfigIsNullOrEmpty() {
        for (Map<String, String> injiConfig : java.util.Arrays.asList(null, Map.<String, String>of())) {
            WalletConfig config = build(injiConfig);

            assertEquals(defaults.getClientIdPrefixesSupported(), config.getClientIdPrefixesSupported());
            assertEquals(defaults.getRequestObjectSigningAlgValuesSupported(),
                    config.getRequestObjectSigningAlgValuesSupported());
            assertEquals(defaults.getVpFormatsSupported(), config.getVpFormatsSupported());
            assertTrue(config.getVerifierTrustAnchors().isEmpty());
        }
    }

    @Test
    void should_useLibraryDefaults_when_walletConfigIsNotValidJson() {
        WalletConfig config = build(Map.of(WALLET_CONFIG_KEY, "not json"));

        assertEquals(defaults.getClientIdPrefixesSupported(), config.getClientIdPrefixesSupported());
        assertEquals(defaults.getRequestObjectSigningAlgValuesSupported(),
                config.getRequestObjectSigningAlgValuesSupported());
    }

    @Test
    void should_applyWalletConfigOverrides_when_walletConfigIsProvided() {
        String json = """
                {
                  "response_types_supported": ["vp_token"],
                  "client_id_prefixes_supported": ["pre-registered", "x509_hash"],
                  "request_object_signing_alg_values_supported": ["EdDSA", "ES256"],
                  "authorization_encryption_alg_values_supported": ["ECDH-ES"],
                  "authorization_encryption_enc_values_supported": ["A256GCM"],
                  "presentation_definition_uri_supported": false,
                  "vp_formats_supported": {
                    "ldp_vc": {"proof_type_values": ["Ed25519Signature2020", "JsonWebSignature2020"]},
                    "mso_mdoc": {"issuerauth_alg_values": [-7], "deviceauth_alg_values": [-7]},
                    "dc+sd-jwt": {"sd-jwt_alg_values": ["EdDSA", "ES256"], "kb-jwt_alg_values": ["ES256"]}
                  }
                }
                """;

        WalletConfig config = build(Map.of(WALLET_CONFIG_KEY, json));

        assertEquals(List.of(ClientIdPrefix.PRE_REGISTERED, ClientIdPrefix.X509_HASH),
                config.getClientIdPrefixesSupported());
        assertEquals(List.of(SignatureAlgorithm.EdDSA, SignatureAlgorithm.ES256),
                config.getRequestObjectSigningAlgValuesSupported());
        assertEquals(List.of(EncryptionAlgorithm.ECDH_ES), config.getAuthorizationEncryptionAlgValuesSupported());
        assertEquals(List.of(EncryptionMethod.A256GCM), config.getAuthorizationEncryptionEncValuesSupported());
        assertEquals(List.of(ResponseType.VP_TOKEN), config.getResponseTypesSupported());
        assertFalse(config.isPresentationDefinitionUriSupported());
        assertEquals(java.util.Set.of(VPFormatType.LDP_VC, VPFormatType.MSO_MDOC, VPFormatType.DC_SD_JWT),
                config.getVpFormatsSupported().keySet());
        LdpVpFormatSupported ldp = (LdpVpFormatSupported) config.getVpFormatsSupported().get(VPFormatType.LDP_VC);
        assertEquals(List.of(ProofType.Ed25519Signature2020, ProofType.JsonWebSignature2020),
                ldp.getProofTypeValues());
    }

    @Test
    void should_fallBackToDefaultsForPrefixesResponseTypesAndFormats_when_keysAreMissing() {
        WalletConfig config = build(Map.of(WALLET_CONFIG_KEY, "{}"));

        assertEquals(defaults.getClientIdPrefixesSupported(), config.getClientIdPrefixesSupported());
        assertEquals(defaults.getResponseTypesSupported(), config.getResponseTypesSupported());
        assertEquals(defaults.getVpFormatsSupported(), config.getVpFormatsSupported());
        assertTrue(config.isPresentationDefinitionUriSupported());
    }

    @Test
    void should_passNullForSigningAndEncryptionLists_when_keysAreMissingFromWalletConfig() {
        WalletConfig config = build(Map.of(WALLET_CONFIG_KEY, "{}"));

        assertNull(config.getRequestObjectSigningAlgValuesSupported());
        assertNull(config.getAuthorizationEncryptionAlgValuesSupported());
        assertNull(config.getAuthorizationEncryptionEncValuesSupported());
    }

    @Test
    void should_skipUnknownEnumValues_when_walletConfigHasUnsupportedValues() {
        String json = "{\"client_id_prefixes_supported\":[\"x509_hash\",\"unknown_prefix\"],"
                + "\"request_object_signing_alg_values_supported\":[\"ES256\",\"RS999\"]}";

        WalletConfig config = build(Map.of(WALLET_CONFIG_KEY, json));

        assertEquals(List.of(ClientIdPrefix.X509_HASH), config.getClientIdPrefixesSupported());
        assertEquals(List.of(SignatureAlgorithm.ES256), config.getRequestObjectSigningAlgValuesSupported());
    }

    @Test
    void should_parseTrustAnchors_when_valueIsJsonArrayOfStrings() {
        WalletConfig config = build(Map.of(VERIFIER_TRUST_ANCHORS_KEY, "[\"root-ca-1\",\"root-ca-2\"]"));

        assertEquals(List.of("root-ca-1", "root-ca-2"), config.getVerifierTrustAnchors());
    }

    @Test
    void should_findKeys_when_keyCaseDiffers() {
        WalletConfig config = build(Map.of("openid4vpverifiertrustanchors", "[\"root-ca-1\"]"));

        assertEquals(List.of("root-ca-1"), config.getVerifierTrustAnchors());
    }

    @Test
    void should_ignoreTrustAnchors_when_valueIsMalformedOrNotStringArray() {
        for (String value : List.of("not json", "{\"a\":1}", "[1,2]", "[\"ok\", 2]", "")) {
            assertTrue(build(Map.of(VERIFIER_TRUST_ANCHORS_KEY, value)).getVerifierTrustAnchors().isEmpty(), value);
        }
    }

    @Test
    void should_useRequestScopedTrustedVerifiersAndValidationFlag_regardlessOfWalletConfig() {
        String json = "{\"trusted_verifiers\":[{\"client_id\":\"from-config\"}],\"validate_trusted_verifier\":false}";
        List<Verifier> verifiers = List.of(new Verifier("request-client", List.of(), null, false,
                io.mosip.openID4VP.constants.SpecVersion.V1));

        WalletConfig config = OpenID4VPWalletConfigBuilder.build(Map.of(WALLET_CONFIG_KEY, json), verifiers, true);

        assertEquals(verifiers, config.getTrustedVerifiers());
        assertTrue(config.getValidateTrustedVerifier());
    }
}
