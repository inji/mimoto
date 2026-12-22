package io.mosip.mimoto.util.mdoc;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.mosip.mimoto.constant.LdpVcV2Constants;
import io.mosip.pixelpass.PixelPass;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class MdocDisplayModelBuilderTest {

    private static final String TEMPLATE_URL =
            "https://inji.github.io/inji-config/mdoc/org.iso.18013.5.1.mDL.svg";
    private static final String NAMESPACE = "org.iso.18013.5.1";

    @Mock
    private PixelPass pixelPass;

    @Mock
    private MdocTemplateResolver templateResolver;

    private final ObjectMapper objectMapper = new ObjectMapper();
    private MdocDisplayModelBuilder builder;

    @BeforeEach
    void setUp() {
        builder = new MdocDisplayModelBuilder(objectMapper, pixelPass, templateResolver);
    }

    @Test
    void resolveTemplateUrlForCredentialDelegatesToResolver() {
        when(templateResolver.isConfigured()).thenReturn(true);
        when(pixelPass.toJson("encoded")).thenReturn(
                "{\"docType\":\"org.iso.18013.5.1.mDL\",\"issuerSigned\":{\"nameSpaces\":{}}}");
        when(templateResolver.resolveTemplateUrl("org.iso.18013.5.1.mDL"))
                .thenReturn(Optional.of(TEMPLATE_URL));

        assertEquals(Optional.of(TEMPLATE_URL), builder.resolveTemplateUrlForCredential("encoded"));
    }

    @Test
    void resolveTemplateUrlForCredentialReturnsEmptyWhenNotConfigured() {
        when(templateResolver.isConfigured()).thenReturn(false);
        assertTrue(builder.resolveTemplateUrlForCredential("encoded").isEmpty());
    }

    @Test
    @SuppressWarnings("unchecked")
    void buildDisplayModelProducesClaimsImagesAndRenderMethod() {
        String decodedJson = """
                {
                  "docType": "org.iso.18013.5.1.mDL",
                  "issuerSigned": {
                    "nameSpaces": {
                      "org.iso.18013.5.1": [
                        {"elementIdentifier":"family_name","elementValue":"Doe"},
                        {"elementIdentifier":"given_name","elementValue":"Jane"},
                        {"elementIdentifier":"birth_date","elementValue":"1990-01-02T00:00:00Z"},
                        {"elementIdentifier":"portrait","elementValue":"not-valid-image"}
                      ]
                    }
                  }
                }
                """;
        when(pixelPass.toJson(anyString())).thenReturn(decodedJson);

        Map<String, Object> model = builder.buildDisplayModel("encoded-mdoc", TEMPLATE_URL);

        Map<String, Map<String, Object>> claims = (Map<String, Map<String, Object>>) model.get("claims");
        assertEquals("Doe", claims.get(NAMESPACE).get("family_name"));
        assertEquals("Jane", claims.get(NAMESPACE).get("given_name"));
        assertEquals("1990-01-02", claims.get(NAMESPACE).get("birth_date"));
        assertEquals("-", claims.get(NAMESPACE).get("portrait"));

        Map<String, String> portraits = (Map<String, String>) model.get("portraits");
        assertEquals(MdocImages.EMPTY_IMAGE, portraits.get(NAMESPACE));

        Map<String, String> signatures = (Map<String, String>) model.get("signatures");
        assertEquals(MdocImages.EMPTY_IMAGE, signatures.get(NAMESPACE));

        List<Map<String, Object>> renderMethod = (List<Map<String, Object>>) model.get(LdpVcV2Constants.RENDER_METHOD);
        assertEquals(1, renderMethod.size());
        assertEquals(LdpVcV2Constants.SVG_MUSTACHE_RENDER_SUITE, renderMethod.get(0).get(LdpVcV2Constants.RENDER_SUITE));
        assertEquals(TEMPLATE_URL, ((Map<?, ?>) renderMethod.get(0).get(LdpVcV2Constants.TEMPLATE)).get("id"));
    }

    @Test
    void buildDisplayModelEscapesXmlInTextClaims() {
        String decodedJson = """
                {
                  "docType": "org.iso.18013.5.1.mDL",
                  "issuerSigned": {
                    "nameSpaces": {
                      "org.iso.18013.5.1": [
                        {"elementIdentifier":"family_name","elementValue":"A&B<C>"}
                      ]
                    }
                  }
                }
                """;
        when(pixelPass.toJson(anyString())).thenReturn(decodedJson);

        Map<String, Object> model = builder.buildDisplayModel("encoded-mdoc", TEMPLATE_URL);
        @SuppressWarnings("unchecked")
        Map<String, Map<String, Object>> claims = (Map<String, Map<String, Object>>) model.get("claims");
        assertEquals("A&amp;B&lt;C&gt;", claims.get(NAMESPACE).get("family_name"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void buildDisplayModelReadsNamespacesFromDocumentsArray() {
        String decodedJson = """
                {
                  "version": "1.0",
                  "documents": [
                    {
                      "docType": "org.iso.18013.5.1.mDL",
                      "issuerSigned": {
                        "nameSpaces": {
                          "org.iso.18013.5.1": [
                            {"elementIdentifier":"family_name","elementValue":"Doe"},
                            {"elementIdentifier":"given_name","elementValue":"Jane"}
                          ]
                        }
                      }
                    }
                  ]
                }
                """;
        when(pixelPass.toJson(anyString())).thenReturn(decodedJson);

        Map<String, Object> model = builder.buildDisplayModel("encoded-mdoc", TEMPLATE_URL);

        Map<String, Map<String, Object>> claims = (Map<String, Map<String, Object>>) model.get("claims");
        assertEquals("Doe", claims.get(NAMESPACE).get("family_name"));
        assertEquals("Jane", claims.get(NAMESPACE).get("given_name"));
    }

    @Test
    void should_display_plain_date_when_birth_date_is_a_plain_string() {
        Map<String, Object> claims = claimsFor("{\"elementIdentifier\":\"birth_date\",\"elementValue\":\"1985-04-29\"}");

        assertEquals("1985-04-29", claims.get("birth_date"));
    }

    @Test
    void should_display_inner_date_when_birth_date_is_a_map() {
        Map<String, Object> claims = claimsFor(
                "{\"elementIdentifier\":\"birth_date\",\"elementValue\":{\"birth_date\":\"1985-04-29\"}}");

        assertEquals("1985-04-29", claims.get("birth_date"));
    }

    @Test
    void should_display_inner_value_when_map_key_has_a_different_name() {
        Map<String, Object> claims = claimsFor(
                "{\"elementIdentifier\":\"birth_date\",\"elementValue\":{\"date\":\"1985-04-29\"}}");

        assertEquals("1985-04-29", claims.get("birth_date"));
    }

    @Test
    void should_trim_time_part_when_map_holds_a_date_time() {
        Map<String, Object> claims = claimsFor(
                "{\"elementIdentifier\":\"expiry_date\",\"elementValue\":{\"expiry_date\":\"2030-04-30T00:00:00Z\"}}");

        assertEquals("2030-04-30", claims.get("expiry_date"));
    }

    @Test
    void should_display_inner_value_when_a_non_date_element_is_a_map() {
        Map<String, Object> claims = claimsFor(
                "{\"elementIdentifier\":\"family_name\",\"elementValue\":{\"family_name\":\"Doe\"}}");

        assertEquals("Doe", claims.get("family_name"));
    }

    @Test
    void should_preserve_child_keys_when_map_has_several_entries() {
        Map<String, Object> claims = claimsFor(
                "{\"elementIdentifier\":\"address\",\"elementValue\":{\"city\":\"Pune\",\"country\":\"IN\"}}");

        assertEquals(Map.of("city", "Pune", "country", "IN"), claims.get("address"));
    }

    @Test
    void should_preserve_basic_vehicle_info_child_keys_for_mvrc_template() {
        Map<String, Object> claims = claimsFor(
                "{\"elementIdentifier\":\"basic_vehicle_info\",\"elementValue\":{\"make\":\"Example\",\"commercial_name\":\"Model\"}}");

        assertEquals(Map.of("make", "Example", "commercial_name", "Model"), claims.get("basic_vehicle_info"));
    }

    @Test
    void should_preserve_single_entry_map_when_key_is_not_the_element_identifier() {
        Map<String, Object> claims = claimsFor(
                "{\"elementIdentifier\":\"basic_vehicle_info\",\"elementValue\":{\"make\":\"Example\"}}");

        assertEquals(Map.of("make", "Example"), claims.get("basic_vehicle_info"));
    }

    @Test
    void should_keep_list_of_maps_as_is_when_element_is_driving_privileges() {
        Map<String, Object> claims = claimsFor(
                "{\"elementIdentifier\":\"driving_privileges\",\"elementValue\":[{\"vehicle_category_code\":\"A\"}]}");

        assertEquals(List.of(Map.of("vehicle_category_code", "A")), claims.get("driving_privileges"));
    }

    @Test
    void should_not_fail_when_map_is_empty() {
        Map<String, Object> claims = claimsFor("{\"elementIdentifier\":\"birth_date\",\"elementValue\":{}}");

        assertEquals(Map.of(), claims.get("birth_date"));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> claimsFor(String issuerSignedItemJson) {
        String decodedJson = """
                {
                  "issuerAuth": [],
                  "nameSpaces": {
                    "org.iso.23220.1": [%s]
                  }
                }
                """.formatted(issuerSignedItemJson);
        when(pixelPass.toJson(anyString())).thenReturn(decodedJson);

        Map<String, Object> model = builder.buildDisplayModel("encoded-mdoc", TEMPLATE_URL);

        return ((Map<String, Map<String, Object>>) model.get("claims")).get("org.iso.23220.1");
    }

    @Test
    void extractDocTypeReadsDocumentsArray() {
        String decodedJson = """
                {
                  "documents": [
                    {
                      "docType": "org.iso.18013.5.1.mDL",
                      "issuerSigned": {"nameSpaces": {}}
                    }
                  ]
                }
                """;
        when(pixelPass.toJson(anyString())).thenReturn(decodedJson);

        assertEquals("org.iso.18013.5.1.mDL", builder.extractDocType("encoded-mdoc"));
    }
}
