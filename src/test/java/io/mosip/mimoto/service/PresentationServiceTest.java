package io.mosip.mimoto.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.mosip.mimoto.constant.CredentialFormat;
import io.mosip.mimoto.dto.mimoto.VCCredentialProperties;
import io.mosip.mimoto.dto.mimoto.VCCredentialResponse;
import io.mosip.mimoto.dto.mimoto.VCCredentialResponseProof;
import io.mosip.openID4VP.constants.SpecVersion;
import io.mosip.mimoto.dto.openid.VerifierDTO;
import io.mosip.mimoto.dto.openid.VerifiersDTO;
import io.mosip.mimoto.dto.openid.presentation.FieldDTO;
import io.mosip.mimoto.dto.openid.presentation.InputDescriptorDTO;
import io.mosip.mimoto.dto.openid.presentation.PresentationDefinitionDTO;
import io.mosip.mimoto.dto.openid.presentation.PresentationRequestDTO;
import io.mosip.mimoto.exception.ErrorConstants;
import io.mosip.mimoto.exception.VPNotCreatedException;
import io.mosip.mimoto.service.impl.DataShareServiceImpl;
import io.mosip.mimoto.service.impl.PresentationServiceImpl;
import io.mosip.mimoto.service.VerifierService;
import io.mosip.mimoto.util.JwtUtils;
import io.mosip.mimoto.util.RestApiClient;
import io.mosip.pixelpass.PixelPass;
import io.mosip.mimoto.util.TestUtilities;
import io.mosip.openID4VP.authorizationRequest.Verifier;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.MockitoJUnitRunner;
import org.springframework.http.MediaType;
import org.springframework.util.MultiValueMap;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

import static io.mosip.mimoto.util.JwtUtils.parseJwtHeader;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@RunWith(MockitoJUnitRunner.class)
public class PresentationServiceTest {
    @Mock
    DataShareServiceImpl dataShareService;

    @Mock
    ObjectMapper objectMapper;

    @Mock
    RestApiClient restApiClient;

    @Mock
    VerifierService verifierService;

    @Mock
    PixelPass pixelPass;

    PresentationServiceImpl presentationService;

    String walletId, clientId, urlEncodedVPAuthorizationRequest;
    VerifiersDTO verifiersDTO;
    VerifierDTO verifierDTO;
    List<Verifier> preRegisteredVerifiers;
    UUID fixedUuid;
    Instant fixedInstant;

    @Before
    public void setup() throws Exception {
        presentationService = new PresentationServiceImpl(dataShareService, objectMapper, restApiClient, verifierService, pixelPass, "%s#vp_token=%s&presentation_submission=%s", "%s#vp_token=%s", 65536);
        when(objectMapper.writeValueAsString(any())).thenReturn("test-data");
        lenient().when(verifierService.getVerifierByClientId(any())).thenReturn(Optional.of(
                VerifierDTO.builder()
                        .redirectUris(List.of(
                                "https://verifier.example.com/",
                                "https://verifier.example.com/success",
                                "https://verifier.example.com/callback",
                                "https://verifier.example.com/error-page",
                                "https://verifier.example.com/redirect"))
                        .build()));

        // Setup for Wallet presentation tests
        walletId = "wallet-123";
        clientId = "test-clientId";
        urlEncodedVPAuthorizationRequest =
                "client_id=test-clientId&presentation_definition_uri=https%3A%2F%2Finji-verify.collab.mosip.net%2Fverifier%2Fpresentation_definition_uri&response_type=vp_token&response_mode=direct_post&nonce=NHgLcWlae745DpfJbUyfdg%253D%253D&response_uri=https%3A%2F%2Finji-verify.collab.mosip.net%2Fverifier%2Fvp-response&state=pcmxBfvdPEcjFObgt%252BLekA%253D%253D";

        verifierDTO = new VerifierDTO(
                clientId,
                List.of("redirect-uri"),
                List.of("https%3A%2F%2Finji-verify.collab.mosip.net%2Fverifier%2Fvp-response"),
                null,
                false,
                SpecVersion.V1
        );
        verifiersDTO = new VerifiersDTO();
        verifiersDTO.setVerifiers(List.of(verifierDTO));
        preRegisteredVerifiers = List.of(
                new Verifier(verifierDTO.getClientId(), verifierDTO.getResponseUris(), null)
        );

        fixedUuid = UUID.fromString("123e4567-e89b-12d3-a456-426614174000");
        fixedInstant = Instant.parse("2025-09-08T12:34:56Z");
    }

    @Test
    public void credentialProofMatchingWithVPRequest() throws Exception {
        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("Ed25519Signature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();
        presentationRequestDTO.setResponseMode("direct_post");
        presentationRequestDTO.setResponseUri("https://verifier.example.com/response");

        Map<String, Object> mockPostResponse = Map.of("redirect_uri", "https://verifier.example.com/success");

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn((VCCredentialProperties) vcCredentialResponse.getCredential());
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class))).thenReturn(mockPostResponse);

        String actualRedirectUrl = presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);

        assertEquals("https://verifier.example.com/success", actualRedirectUrl);
        verify(restApiClient).postApi(eq("https://verifier.example.com/response"), any(), any(), eq(Map.class));
    }

    @Test
    public void authorizePresentation_redirectMode_returnsRedirectUrlWithVpTokenAndPresentationSubmission() throws Exception {
        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("Ed25519Signature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();
        presentationRequestDTO.setResponseMode(null);

        doReturn(vcCredentialResponse).when(dataShareService).downloadCredentialFromDataShare(eq(presentationRequestDTO));
        doReturn((VCCredentialProperties) vcCredentialResponse.getCredential()).when(objectMapper)
                .convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class));
        doReturn("test-data").when(objectMapper).writeValueAsString(any());

        String vpToken = "test-data";
        String presentationSubmission = "test-data";
        String redirectUri = presentationRequestDTO.getRedirectUri();
        String expected = String.format("%s#vp_token=%s&presentation_submission=%s",
                redirectUri,
                Base64.getUrlEncoder().encodeToString(vpToken.getBytes(StandardCharsets.UTF_8)),
                URLEncoder.encode(presentationSubmission, StandardCharsets.UTF_8));

        String actual = presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);

        assertEquals(expected, actual);
        verify(restApiClient, never()).postApi(anyString(), any(), any(), eq(Map.class));
    }

    @Test
    public void authorizePresentation_redirectMode_throwsWhenRedirectUrlExceedsMaxHeaderSize() throws Exception {
        PresentationServiceImpl serviceWithSmallHeaderLimit = new PresentationServiceImpl(
                dataShareService,
                objectMapper,
                restApiClient,
                verifierService,
                pixelPass,
                "%s#vp_token=%s&presentation_submission=%s",
                "%s#vp_token=%s",
                200
        );

        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("Ed25519Signature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();
        presentationRequestDTO.setResponseMode(null);

        doReturn(vcCredentialResponse).when(dataShareService).downloadCredentialFromDataShare(eq(presentationRequestDTO));
        doReturn((VCCredentialProperties) vcCredentialResponse.getCredential()).when(objectMapper)
                .convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class));
        doReturn("p".repeat(500)).when(objectMapper).writeValueAsString(any());

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> serviceWithSmallHeaderLimit.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23));

        assertEquals(
                ErrorConstants.URI_TOO_LONG.getErrorCode() + " --> " + ErrorConstants.URI_TOO_LONG.getErrorMessage(),
                ex.getMessage());
        verify(restApiClient, never()).postApi(anyString(), any(), any(), eq(Map.class));
    }

    @Test(expected = VPNotCreatedException.class)
    public void credentialProofMismatchWithVPRequest() throws IOException {
        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("RSASignature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();
        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn((VCCredentialProperties) vcCredentialResponse.getCredential());
        presentationService.processVPRequest(TestUtilities.getPresentationRequestDTO(), SpecVersion.DRAFT_23);
    }

    @Test
    public void sdJwtCredentialMatchingWithVPRequest() throws Exception {
        VCCredentialResponse vcCredentialResponse = createSDJwtCredentialResponse("vc+sd-jwt");
        PresentationRequestDTO presentationRequestDTO = createSDJwtPresentationRequest();
        presentationRequestDTO.setResponseMode("direct_post");
        presentationRequestDTO.setResponseUri("https://verifier.example.com/response");
        Map<String, Object> jwtHeaders = Map.of("alg", "ES256", "typ", "JWT");
        Map<String, Object> mockPostResponse = Map.of("redirect_uri", "https://verifier.example.com/success");
        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(String.class)))
                .thenReturn("eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.test.signature");
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class))).thenReturn(mockPostResponse);

        try (MockedStatic<JwtUtils> jwtUtilsMock = mockStatic(JwtUtils.class)) {
            jwtUtilsMock.when(() -> parseJwtHeader(anyString())).thenReturn(jwtHeaders);

            String actualRedirectUrl = presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);

            assertEquals("https://verifier.example.com/success", actualRedirectUrl);
            verify(restApiClient).postApi(eq("https://verifier.example.com/response"), any(), any(), eq(Map.class));
        }
    }

    @Test(expected = VPNotCreatedException.class)
    public void nullPresentationDefinitionWithVPRequest() throws IOException {
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();
        presentationRequestDTO.setPresentationDefinition(null);

        presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);
    }

    @Test
    public void constructPresentationDefinitionForLdpVcCredential() {
        VCCredentialResponse vcCredentialResponse = createLdpVcCredentialResponse();
        VCCredentialProperties credential = (VCCredentialProperties) vcCredentialResponse.getCredential();
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn(credential);

        PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

        assertNotNull(result);
        assertNotNull(result.getId());
        assertEquals(1, result.getInputDescriptors().size());

        InputDescriptorDTO inputDescriptor = result.getInputDescriptors().get(0);
        assertNotNull(inputDescriptor.getId());
        assertTrue(inputDescriptor.getFormat().containsKey("ldpVc"));
        assertTrue(inputDescriptor.getFormat().get("ldpVc").containsKey("proofTypes"));
    }

    @Test
    public void constructPresentationDefinitionForSdJwtCredential() {
        VCCredentialResponse vcCredentialResponse = createSDJwtCredentialResponse("vc+sd-jwt");
        Map<String, Object> jwtPayload = Map.of("type", Arrays.asList("VerifiableCredential", "TestCredential"));
        Map<String, Object> jwtHeaders = Map.of("alg", "ES256", "typ", "JWT");

        try (MockedStatic<JwtUtils> jwtUtilsMock = mockStatic(JwtUtils.class)) {
            jwtUtilsMock.when(() -> JwtUtils.extractJwtPayloadFromSdJwt(anyString())).thenReturn(jwtPayload);
            jwtUtilsMock.when(() -> JwtUtils.parseJwtHeader(anyString())).thenReturn(jwtHeaders);

            PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

            assertNotNull(result);
            assertEquals(1, result.getInputDescriptors().size());
            assertTrue(result.getInputDescriptors().get(0).getFormat().containsKey("vc+sd-jwt"));
        }
    }

    @Test
    public void should_includeTypeValuesAndBindingFalse_when_constructingDcqlQueryForLdpVc() {
        VCCredentialResponse vcCredentialResponse = createLdpVcCredentialResponse();
        VCCredentialProperties credential = (VCCredentialProperties) vcCredentialResponse.getCredential();
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn(credential);

        Map<String, Object> result = presentationService.constructDcqlQuery(vcCredentialResponse);

        assertNotNull(result);
        assertTrue(result.containsKey("credentials"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> credentials = (List<Map<String, Object>>) result.get("credentials");
        assertEquals(1, credentials.size());
        assertEquals(CredentialFormat.LDP_VC.getFormat(), credentials.get(0).get("format"));
        assertNotNull(credentials.get(0).get("id"));
        assertEquals(false, credentials.get(0).get("require_cryptographic_holder_binding"));
        assertTrue(((Map<?, ?>) credentials.get(0).get("meta")).containsKey("type_values"));
    }

    @Test
    public void should_omitMetaTypeValues_when_ldpVcTypeIsMissing() {
        VCCredentialResponse vcCredentialResponse = createLdpVcCredentialResponse();
        VCCredentialProperties credential = (VCCredentialProperties) vcCredentialResponse.getCredential();
        credential.setType(null);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn(credential);

        Map<String, Object> result = presentationService.constructDcqlQuery(vcCredentialResponse);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> credentials = (List<Map<String, Object>>) result.get("credentials");
        assertNull(credentials.get(0).get("meta"));
    }

    @Test
    public void should_includeVctValuesAndBindingFalse_when_constructingDcqlQueryForSdJwt() {
        VCCredentialResponse vcCredentialResponse = createSDJwtCredentialResponse("dc+sd-jwt");
        Map<String, Object> jwtPayload = Map.of("vct", "https://example.com/TestCredential");

        try (MockedStatic<JwtUtils> jwtUtilsMock = mockStatic(JwtUtils.class)) {
            jwtUtilsMock.when(() -> JwtUtils.extractJwtPayloadFromSdJwt(anyString())).thenReturn(jwtPayload);

            Map<String, Object> result = presentationService.constructDcqlQuery(vcCredentialResponse);

            assertNotNull(result);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> credentials = (List<Map<String, Object>>) result.get("credentials");
            assertEquals("dc+sd-jwt", credentials.get(0).get("format"));
            assertEquals(false, credentials.get(0).get("require_cryptographic_holder_binding"));
            @SuppressWarnings("unchecked")
            Map<String, Object> meta = (Map<String, Object>) credentials.get(0).get("meta");
            assertEquals(List.of("https://example.com/TestCredential"), meta.get("vct_values"));
        }
    }

    @Test
    public void should_includeDocTypeValueInMeta_when_msoMdocDocTypeIsExtracted() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2RkYXRh");

        String msoJson = "{\"nameSpaces\":{},\"issuerAuth\":[{\"1\":-7},{},{\"docType\":\"org.iso.18013.5.1.mDL\"},\"sig\"]}";
        when(pixelPass.toJson("o2RkYXRh")).thenReturn(msoJson);
        when(objectMapper.readValue(eq(msoJson), any(TypeReference.class)))
                .thenReturn(Map.of("nameSpaces", Map.of(), "issuerAuth",
                        List.of(Map.of("1", -7), Map.of(), Map.of("docType", "org.iso.18013.5.1.mDL"), "sig")));

        Map<String, Object> result = presentationService.constructDcqlQuery(vcCredentialResponse);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> credentials = (List<Map<String, Object>>) result.get("credentials");
        assertEquals(CredentialFormat.MSO_MDOC.getFormat(), credentials.get(0).get("format"));
        assertEquals(false, credentials.get(0).get("require_cryptographic_holder_binding"));
        @SuppressWarnings("unchecked")
        Map<String, Object> meta = (Map<String, Object>) credentials.get(0).get("meta");
        assertNotNull(meta);
        assertEquals("org.iso.18013.5.1.mDL", meta.get("doctype_value"));
    }

    @Test
    public void should_includeDocTypeValueInMeta_when_msoMdocLegacyVariant1WithTopLevelDocType() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2RkYXRh");

        String msoJson = "{\"docType\":\"org.iso.18013.5.1.mDL\",\"issuerSigned\":{\"issuerAuth\":[],\"nameSpaces\":{}}}";
        when(pixelPass.toJson("o2RkYXRh")).thenReturn(msoJson);
        Map<String, Object> issuerSigned = new HashMap<>();
        issuerSigned.put("issuerAuth", List.of());
        issuerSigned.put("nameSpaces", Map.of());
        Map<String, Object> rootMap = new HashMap<>();
        rootMap.put("docType", "org.iso.18013.5.1.mDL");
        rootMap.put("issuerSigned", issuerSigned);
        when(objectMapper.readValue(eq(msoJson), any(TypeReference.class))).thenReturn(rootMap);

        Map<String, Object> result = presentationService.constructDcqlQuery(vcCredentialResponse);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> credentials = (List<Map<String, Object>>) result.get("credentials");
        @SuppressWarnings("unchecked")
        Map<String, Object> meta = (Map<String, Object>) credentials.get(0).get("meta");
        assertNotNull(meta);
        assertEquals("org.iso.18013.5.1.mDL", meta.get("doctype_value"));
    }

    @Test
    public void should_includeDocTypeValueInMeta_when_msoMdocLegacyVariant2WithDocumentsArray() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2RkYXRh");

        String msoJson = "{\"documents\":[{\"docType\":\"org.iso.18013.5.1.mDL\",\"issuerSigned\":{}}]}";
        when(pixelPass.toJson("o2RkYXRh")).thenReturn(msoJson);
        Map<String, Object> docEntry = new HashMap<>();
        docEntry.put("docType", "org.iso.18013.5.1.mDL");
        docEntry.put("issuerSigned", Map.of());
        Map<String, Object> rootMap = new HashMap<>();
        rootMap.put("documents", List.of(docEntry));
        when(objectMapper.readValue(eq(msoJson), any(TypeReference.class))).thenReturn(rootMap);

        Map<String, Object> result = presentationService.constructDcqlQuery(vcCredentialResponse);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> credentials = (List<Map<String, Object>>) result.get("credentials");
        @SuppressWarnings("unchecked")
        Map<String, Object> meta = (Map<String, Object>) credentials.get(0).get("meta");
        assertNotNull(meta);
        assertEquals("org.iso.18013.5.1.mDL", meta.get("doctype_value"));
    }

    @Test
    public void should_throwVPNotCreatedException_when_pixelPassReturnsNullInDcqlQuery() {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2RkYXRh");

        when(pixelPass.toJson("o2RkYXRh")).thenReturn(null);

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.constructDcqlQuery(vcCredentialResponse));

        assertEquals(
                ErrorConstants.INVALID_REQUEST.getErrorCode() + " --> " + ErrorConstants.INVALID_REQUEST.getErrorMessage(),
                ex.getMessage());
    }

    @Test
    public void should_throwVPNotCreatedException_when_pixelPassThrowsExceptionInDcqlQuery() {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2RkYXRh");

        when(pixelPass.toJson("o2RkYXRh")).thenThrow(new RuntimeException("decode error"));

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.constructDcqlQuery(vcCredentialResponse));

        assertEquals(
                ErrorConstants.INVALID_REQUEST.getErrorCode() + " --> " + ErrorConstants.INVALID_REQUEST.getErrorMessage(),
                ex.getMessage());
    }

    @Test
    public void should_throwVPNotCreatedException_when_pixelPassReturnsMalformedJsonInDcqlQuery() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2RkYXRh");

        String malformedJson = "[not-a-map]";
        when(pixelPass.toJson("o2RkYXRh")).thenReturn(malformedJson);
        when(objectMapper.readValue(eq(malformedJson), any(TypeReference.class)))
                .thenThrow(new JsonProcessingException("parse error") {});

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.constructDcqlQuery(vcCredentialResponse));

        assertEquals(
                ErrorConstants.INVALID_REQUEST.getErrorCode() + " --> " + ErrorConstants.INVALID_REQUEST.getErrorMessage(),
                ex.getMessage());
    }

    @Test
    public void should_throwVPNotCreatedException_when_docTypeIsMissingInAllMsoMdocShapesInDcqlQuery() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2RkYXRh");

        String msoJson = "{\"nameSpaces\":{},\"issuerAuth\":[{\"1\":-7},{},\"sig\"]}";
        when(pixelPass.toJson("o2RkYXRh")).thenReturn(msoJson);
        when(objectMapper.readValue(eq(msoJson), any(TypeReference.class)))
                .thenReturn(Map.of("nameSpaces", Map.of(), "issuerAuth", List.of(Map.of("1", -7), Map.of(), "sig")));

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.constructDcqlQuery(vcCredentialResponse));

        assertEquals(
                ErrorConstants.INVALID_REQUEST.getErrorCode() + " --> " + ErrorConstants.INVALID_REQUEST.getErrorMessage(),
                ex.getMessage());
    }

    @Test
    public void should_postRawJsonVpTokenWithoutPresentationSubmission_when_dcqlDirectPost() throws Exception {
        VCCredentialResponse vcCredentialResponse = createLdpVcCredentialResponse();
        VCCredentialProperties credential = (VCCredentialProperties) vcCredentialResponse.getCredential();

        String queryId = "0b362b84-25ad-4e32-9234-dea6807d7451";
        String dcqlQuery = "{\"credentials\":[{\"id\":\"" + queryId + "\",\"format\":\"ldp_vc\",\"require_cryptographic_holder_binding\":false}]}";
        Map<String, Object> dcqlQueryMap = Map.of(
                "credentials", List.of(Map.of(
                        "id", queryId,
                        "format", "ldp_vc",
                        "require_cryptographic_holder_binding", false)));

        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery(dcqlQuery)
                .clientId("test-client")
                .responseMode("direct_post")
                .responseUri("https://verifier.example.com/v2/vp-submission/direct-post")
                .redirectUri("https://verifier.example.com/redirect")
                .state("session-state")
                .build();

        Map<String, Object> mockPostResponse = Map.of("redirect_uri", "https://verifier.example.com/success");

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.readValue(eq(dcqlQuery), any(TypeReference.class))).thenReturn(dcqlQueryMap);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn(credential);
        when(objectMapper.writeValueAsString(any())).thenReturn("{\"0b362b84-25ad-4e32-9234-dea6807d7451\":[{}]}");
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class))).thenReturn(mockPostResponse);

        String redirect = presentationService.processVPRequest(presentationRequestDTO, SpecVersion.V1);

        assertEquals("https://verifier.example.com/success", redirect);

        ArgumentCaptor<Object> vpTokenMapCaptor = ArgumentCaptor.forClass(Object.class);
        verify(objectMapper).writeValueAsString(vpTokenMapCaptor.capture());
        @SuppressWarnings("unchecked")
        Map<String, Object> capturedVpTokenMap = (Map<String, Object>) vpTokenMapCaptor.getValue();
        @SuppressWarnings("unchecked")
        List<Object> presentations = (List<Object>) capturedVpTokenMap.get(queryId);
        assertEquals(1, presentations.size());
        // Data Share DCQL always submits plain VC, not unbound VP
        assertSame(credential, presentations.get(0));

        ArgumentCaptor<MultiValueMap> bodyCaptor = ArgumentCaptor.forClass(MultiValueMap.class);
        verify(restApiClient).postApi(
                eq("https://verifier.example.com/v2/vp-submission/direct-post"),
                eq(MediaType.APPLICATION_FORM_URLENCODED),
                bodyCaptor.capture(),
                eq(Map.class));

        MultiValueMap<String, String> body = bodyCaptor.getValue();
        assertEquals("{\"0b362b84-25ad-4e32-9234-dea6807d7451\":[{}]}", body.getFirst("vp_token"));
        assertNull(body.getFirst("presentation_submission"));
        assertEquals("session-state", body.getFirst("state"));
    }

    @Test
    public void should_returnFragmentRedirectWithUrlEncodedVpToken_when_dcqlResponseModeIsNotDirectPost() throws Exception {
        VCCredentialResponse vcCredentialResponse = createLdpVcCredentialResponse();
        VCCredentialProperties credential = (VCCredentialProperties) vcCredentialResponse.getCredential();

        String queryId = "0b362b84-25ad-4e32-9234-dea6807d7451";
        String dcqlQuery = "{\"credentials\":[{\"id\":\"" + queryId + "\",\"format\":\"ldp_vc\"}]}";
        Map<String, Object> dcqlQueryMap = Map.of(
                "credentials", List.of(Map.of("id", queryId, "format", "ldp_vc")));
        String vpTokenJson = "{\"" + queryId + "\":[{\"type\":[\"VerifiableCredential\"]}]}";
        String redirectUri = "https://verifier.example.com/redirect";

        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery(dcqlQuery)
                .clientId("test-client")
                .redirectUri(redirectUri)
                .build();

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.readValue(eq(dcqlQuery), any(TypeReference.class))).thenReturn(dcqlQueryMap);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn(credential);
        when(objectMapper.writeValueAsString(any())).thenReturn(vpTokenJson);

        String actual = presentationService.processVPRequest(presentationRequestDTO, SpecVersion.V1);

        String expected = String.format("%s#vp_token=%s",
                redirectUri,
                URLEncoder.encode(vpTokenJson, StandardCharsets.UTF_8));
        assertEquals(expected, actual);
        verify(restApiClient, never()).postApi(anyString(), any(), any(), eq(Map.class));
    }

    @Test
    public void should_throwUriTooLong_when_dcqlRedirectExceedsHeaderLimit() throws Exception {
        PresentationServiceImpl serviceWithSmallHeaderLimit = new PresentationServiceImpl(
                dataShareService,
                objectMapper,
                restApiClient,
                verifierService,
                pixelPass,
                "%s#vp_token=%s&presentation_submission=%s",
                "%s#vp_token=%s",
                50
        );

        VCCredentialResponse vcCredentialResponse = createLdpVcCredentialResponse();
        VCCredentialProperties credential = (VCCredentialProperties) vcCredentialResponse.getCredential();
        String queryId = "query-1";
        String dcqlQuery = "{\"credentials\":[{\"id\":\"" + queryId + "\",\"format\":\"ldp_vc\"}]}";
        Map<String, Object> dcqlQueryMap = Map.of(
                "credentials", List.of(Map.of("id", queryId, "format", "ldp_vc")));

        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery(dcqlQuery)
                .redirectUri("https://verifier.example.com/redirect")
                .build();

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.readValue(eq(dcqlQuery), any(TypeReference.class))).thenReturn(dcqlQueryMap);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn(credential);
        when(objectMapper.writeValueAsString(any())).thenReturn("{\"query-1\":[" + "x".repeat(200) + "]}");

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> serviceWithSmallHeaderLimit.processVPRequest(presentationRequestDTO, SpecVersion.V1));

        assertEquals(
                ErrorConstants.URI_TOO_LONG.getErrorCode() + " --> " + ErrorConstants.URI_TOO_LONG.getErrorMessage(),
                ex.getMessage());
        verify(restApiClient, never()).postApi(anyString(), any(), any(), eq(Map.class));
    }

    @Test
    public void should_rejectRequest_when_dcqlQueryIsBlankForV1() throws Exception {
        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery("   ")
                .redirectUri("https://verifier.example.com/redirect")
                .build();

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.processVPRequest(presentationRequestDTO, SpecVersion.V1));
        assertEquals(ErrorConstants.INVALID_REQUEST.getErrorCode(), ex.getErrorCode());
        verify(dataShareService, never()).downloadCredentialFromDataShare(any());
    }

    @Test
    public void should_rejectDcqlAuthorize_when_noCredentialQueryMatchesFormat() throws Exception {
        VCCredentialResponse vcCredentialResponse = createLdpVcCredentialResponse();
        String dcqlQuery = "{\"credentials\":[{\"id\":\"q1\",\"format\":\"vc+sd-jwt\"}]}";
        Map<String, Object> dcqlQueryMap = Map.of(
                "credentials", List.of(Map.of("id", "q1", "format", "vc+sd-jwt")));

        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery(dcqlQuery)
                .redirectUri("https://verifier.example.com/redirect")
                .build();

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.readValue(eq(dcqlQuery), any(TypeReference.class))).thenReturn(dcqlQueryMap);

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.processVPRequest(presentationRequestDTO, SpecVersion.V1));
        assertEquals(ErrorConstants.INVALID_REQUEST.getErrorCode(), ex.getErrorCode());
    }

    @Test
    public void should_rejectRequest_when_specVersionIsNullOrUnsupported() {
        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery("{\"credentials\":[]}")
                .build();

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.processVPRequest(presentationRequestDTO, null));
        assertEquals(ErrorConstants.INVALID_REQUEST.getErrorCode(), ex.getErrorCode());
    }

    @Test
    public void should_rejectDcqlAuthorize_when_credentialsIsNotAList() throws Exception {
        VCCredentialResponse vcCredentialResponse = createLdpVcCredentialResponse();
        String dcqlQuery = "{\"credentials\":{\"id\":\"x\"}}";
        Map<String, Object> dcqlQueryMap = Map.of("credentials", Map.of("id", "x"));

        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery(dcqlQuery)
                .redirectUri("https://verifier.example.com/redirect")
                .build();

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.readValue(eq(dcqlQuery), any(TypeReference.class))).thenReturn(dcqlQueryMap);

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.processVPRequest(presentationRequestDTO, SpecVersion.V1));
        assertEquals(ErrorConstants.INVALID_REQUEST.getErrorCode(), ex.getErrorCode());
    }

    @Test
    public void should_rejectDcqlAuthorize_when_credentialFormatIsNotString() throws Exception {
        VCCredentialResponse vcCredentialResponse = createLdpVcCredentialResponse();
        String dcqlQuery = "{\"credentials\":[{\"id\":\"q1\",\"format\":123}]}";
        Map<String, Object> dcqlQueryMap = Map.of(
                "credentials", List.of(Map.of("id", "q1", "format", 123)));

        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery(dcqlQuery)
                .redirectUri("https://verifier.example.com/redirect")
                .build();

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.readValue(eq(dcqlQuery), any(TypeReference.class))).thenReturn(dcqlQueryMap);

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.processVPRequest(presentationRequestDTO, SpecVersion.V1));
        assertEquals(ErrorConstants.INVALID_REQUEST.getErrorCode(), ex.getErrorCode());
    }

    @Test
    public void should_rejectDcqlAuthorize_when_downloadedCredentialFormatIsNull() throws Exception {
        VCCredentialResponse vcCredentialResponse = createLdpVcCredentialResponse();
        vcCredentialResponse.setFormat(null);
        String dcqlQuery = "{\"credentials\":[{\"id\":\"q1\",\"format\":\"ldp_vc\"}]}";

        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery(dcqlQuery)
                .redirectUri("https://verifier.example.com/redirect")
                .build();

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.processVPRequest(presentationRequestDTO, SpecVersion.V1));
        assertEquals(ErrorConstants.INVALID_REQUEST.getErrorCode(), ex.getErrorCode());
    }

    // Tests for handleVPAuthorizationRequest removed - method moved to WalletPresentationService

    @Test
    public void should_submitRawMsoMdocStringAsVpToken_when_dcqlDirectPost() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2d2ZXJzaW9uYzEuMA==");

        String queryId = "mdoc-query-1";
        String dcqlQuery = "{\"credentials\":[{\"id\":\"" + queryId + "\",\"format\":\"mso_mdoc\",\"require_cryptographic_holder_binding\":false}]}";
        Map<String, Object> dcqlQueryMap = Map.of(
                "credentials", List.of(Map.of("id", queryId, "format", "mso_mdoc", "require_cryptographic_holder_binding", false)));

        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery(dcqlQuery)
                .clientId("test-client")
                .responseMode("direct_post")
                .responseUri("https://verifier.example.com/vp-submission")
                .redirectUri("https://verifier.example.com/redirect")
                .state("session-state")
                .build();

        Map<String, Object> mockPostResponse = Map.of("redirect_uri", "https://verifier.example.com/success");

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.readValue(eq(dcqlQuery), any(TypeReference.class))).thenReturn(dcqlQueryMap);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(String.class)))
                .thenReturn("o2d2ZXJzaW9uYzEuMA==");
        when(objectMapper.writeValueAsString(any())).thenReturn("{\"" + queryId + "\":[\"o2d2ZXJzaW9uYzEuMA==\"]}");
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class))).thenReturn(mockPostResponse);

        String redirect = presentationService.processVPRequest(presentationRequestDTO, SpecVersion.V1);

        assertEquals("https://verifier.example.com/success", redirect);

        ArgumentCaptor<Object> vpTokenMapCaptor = ArgumentCaptor.forClass(Object.class);
        verify(objectMapper).writeValueAsString(vpTokenMapCaptor.capture());
        assertEquals(Map.of(queryId, List.of("o2d2ZXJzaW9uYzEuMA==")), vpTokenMapCaptor.getValue());

        ArgumentCaptor<MultiValueMap> bodyCaptor = ArgumentCaptor.forClass(MultiValueMap.class);
        verify(restApiClient).postApi(
                eq("https://verifier.example.com/vp-submission"),
                eq(MediaType.APPLICATION_FORM_URLENCODED),
                bodyCaptor.capture(),
                eq(Map.class));
        MultiValueMap<String, String> body = bodyCaptor.getValue();
        assertEquals("{\"" + queryId + "\":[\"o2d2ZXJzaW9uYzEuMA==\"]}", body.getFirst("vp_token"));
        assertNull(body.getFirst("presentation_submission"));
        assertEquals("session-state", body.getFirst("state"));
    }

    @Test
    public void should_returnUrlEncodedMsoMdocVpToken_when_dcqlFragmentRedirect() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2d2ZXJzaW9uYzEuMA==");

        String queryId = "mdoc-query-1";
        String dcqlQuery = "{\"credentials\":[{\"id\":\"" + queryId + "\",\"format\":\"mso_mdoc\"}]}";
        Map<String, Object> dcqlQueryMap = Map.of(
                "credentials", List.of(Map.of("id", queryId, "format", "mso_mdoc")));
        String vpTokenJson = "{\"" + queryId + "\":[\"o2d2ZXJzaW9uYzEuMA==\"]}";
        String redirectUri = "https://verifier.example.com/redirect";

        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery(dcqlQuery)
                .clientId("test-client")
                .redirectUri(redirectUri)
                .build();

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.readValue(eq(dcqlQuery), any(TypeReference.class))).thenReturn(dcqlQueryMap);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(String.class)))
                .thenReturn("o2d2ZXJzaW9uYzEuMA==");
        when(objectMapper.writeValueAsString(any())).thenReturn(vpTokenJson);

        String actual = presentationService.processVPRequest(presentationRequestDTO, SpecVersion.V1);

        String expected = String.format("%s#vp_token=%s", redirectUri, URLEncoder.encode(vpTokenJson, StandardCharsets.UTF_8));
        assertEquals(expected, actual);

        ArgumentCaptor<Object> vpTokenMapCaptor = ArgumentCaptor.forClass(Object.class);
        verify(objectMapper).writeValueAsString(vpTokenMapCaptor.capture());
        assertEquals(Map.of(queryId, List.of("o2d2ZXJzaW9uYzEuMA==")), vpTokenMapCaptor.getValue());

        verify(restApiClient, never()).postApi(anyString(), any(), any(), eq(Map.class));
    }

    @Test
    public void should_rejectMsoMdocDcqlAuthorize_when_queryDeclaresClaims() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2d2ZXJzaW9uYzEuMA==");

        String queryId = "mdoc-query-1";
        String dcqlQuery = "{\"credentials\":[{\"id\":\"" + queryId + "\",\"format\":\"mso_mdoc\","
                + "\"claims\":[{\"path\":[\"org.iso.18013.5.1\",\"family_name\"]}]}]}";
        Map<String, Object> dcqlQueryMap = Map.of(
                "credentials", List.of(Map.of(
                        "id", queryId,
                        "format", "mso_mdoc",
                        "claims", List.of(Map.of("path", List.of("org.iso.18013.5.1", "family_name"))))));

        PresentationRequestDTO presentationRequestDTO = PresentationRequestDTO.builder()
                .resource("http://datashare.example/resource")
                .dcqlQuery(dcqlQuery)
                .clientId("test-client")
                .responseMode("direct_post")
                .responseUri("https://verifier.example.com/vp-submission")
                .redirectUri("https://verifier.example.com/redirect")
                .state("session-state")
                .build();

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.readValue(eq(dcqlQuery), any(TypeReference.class))).thenReturn(dcqlQueryMap);

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.processVPRequest(presentationRequestDTO, SpecVersion.V1));

        assertEquals(ErrorConstants.INVALID_REQUEST.getErrorCode() + " --> " + ErrorConstants.INVALID_REQUEST.getErrorMessage(),
                ex.getMessage());
        verify(restApiClient, never()).postApi(anyString(), any(), any(), eq(Map.class));
    }

    @Test
    public void should_includeLimitDisclosureAndDocTypeField_when_msoMdocDocTypeIsExtracted() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2RkYXRh");

        String msoJson = "{\"issuerAuth\":[{\"docType\":\"org.iso.18013.5.1.mDL\"}]}";
        when(pixelPass.toJson("o2RkYXRh")).thenReturn(msoJson);
        when(objectMapper.readValue(eq(msoJson), any(TypeReference.class)))
                .thenReturn(Map.of("issuerAuth", List.of(Map.of("docType", "org.iso.18013.5.1.mDL"))));

        PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

        assertNotNull(result);
        assertEquals(1, result.getInputDescriptors().size());
        InputDescriptorDTO inputDescriptor = result.getInputDescriptors().get(0);
        assertEquals("org.iso.18013.5.1.mDL", inputDescriptor.getId());
        assertTrue(inputDescriptor.getFormat().containsKey("mso_mdoc"));
        assertEquals("required", inputDescriptor.getConstraints().getLimitDisclosure());
        assertNotNull(inputDescriptor.getConstraints().getFields());
        assertEquals(1, inputDescriptor.getConstraints().getFields().length);
        FieldDTO field = inputDescriptor.getConstraints().getFields()[0];
        assertArrayEquals(new String[]{"$.docType"}, field.getPath());
        assertEquals("org.iso.18013.5.1.mDL", field.getFilter().getPattern());
        assertEquals("string", field.getFilter().getType());
    }

    @Test
    public void should_throwVPNotCreatedException_when_pixelPassReturnsNullInPresentationDefinition() {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2RkYXRh");

        when(pixelPass.toJson("o2RkYXRh")).thenReturn(null);

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.constructPresentationDefinition(vcCredentialResponse));

        assertEquals(
                ErrorConstants.INVALID_REQUEST.getErrorCode() + " --> " + ErrorConstants.INVALID_REQUEST.getErrorMessage(),
                ex.getMessage());
    }

    @Test
    public void should_throwVPNotCreatedException_when_docTypeIsMissingInAllMsoMdocShapesInPresentationDefinition() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential("o2RkYXRh");

        String msoJson = "{\"nameSpaces\":{},\"issuerAuth\":[{\"1\":-7},{},\"sig\"]}";
        when(pixelPass.toJson("o2RkYXRh")).thenReturn(msoJson);
        when(objectMapper.readValue(eq(msoJson), any(TypeReference.class)))
                .thenReturn(Map.of("nameSpaces", Map.of(), "issuerAuth", List.of(Map.of("1", -7), Map.of(), "sig")));

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.constructPresentationDefinition(vcCredentialResponse));

        assertEquals(
                ErrorConstants.INVALID_REQUEST.getErrorCode() + " --> " + ErrorConstants.INVALID_REQUEST.getErrorMessage(),
                ex.getMessage());
    }

    @Test
    public void should_throwVPNotCreatedException_when_msoMdocCredentialIsNotStringInDcqlQuery() {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential(Map.of("issuerAuth", List.of()));

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.constructDcqlQuery(vcCredentialResponse));

        assertEquals(
                ErrorConstants.INVALID_REQUEST.getErrorCode() + " --> " + ErrorConstants.INVALID_REQUEST.getErrorMessage(),
                ex.getMessage());
        verifyNoInteractions(pixelPass);
    }

    @Test
    public void should_throwVPNotCreatedException_when_msoMdocCredentialIsNotStringInPresentationDefinition() {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential(Map.of("issuerAuth", List.of()));

        VPNotCreatedException ex = assertThrows(VPNotCreatedException.class,
                () -> presentationService.constructPresentationDefinition(vcCredentialResponse));

        assertEquals(
                ErrorConstants.INVALID_REQUEST.getErrorCode() + " --> " + ErrorConstants.INVALID_REQUEST.getErrorMessage(),
                ex.getMessage());
        verifyNoInteractions(pixelPass);
    }

    @Test
    public void should_throwVPNotCreatedException_when_msoMdocCredentialIsNull() {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.MSO_MDOC.getFormat());
        vcCredentialResponse.setCredential(null);

        assertThrows(VPNotCreatedException.class,
                () -> presentationService.constructDcqlQuery(vcCredentialResponse));
        assertThrows(VPNotCreatedException.class,
                () -> presentationService.constructPresentationDefinition(vcCredentialResponse));
        verifyNoInteractions(pixelPass);
    }

    // Helper methods
    private VCCredentialResponse createSDJwtCredentialResponse(String format) {
        VCCredentialResponse response = new VCCredentialResponse();
        response.setFormat(format);
        response.setCredential("eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.test.signature");
        return response;
    }

    private PresentationRequestDTO createSDJwtPresentationRequest() {
        PresentationRequestDTO request = new PresentationRequestDTO();
        request.setRedirectUri("test_redirect_uri");

        Map<String, Map<String, List<String>>> format = Map.of(
                "vc+sd-jwt", Map.of("sd-jwt_alg_values", Arrays.asList("ES256"))
        );

        InputDescriptorDTO inputDescriptor = InputDescriptorDTO.builder()
                .id("test-id")
                .format(format)
                .build();

        PresentationDefinitionDTO presentationDefinition = PresentationDefinitionDTO.builder()
                .id("test-presentation-def")
                .inputDescriptors(Arrays.asList(inputDescriptor))
                .build();

        request.setPresentationDefinition(presentationDefinition);
        return request;
    }

    private VCCredentialResponse createLdpVcCredentialResponse() {
        VCCredentialResponse response = new VCCredentialResponse();
        response.setFormat(CredentialFormat.LDP_VC.getFormat());

        VCCredentialProperties credential = new VCCredentialProperties();
        credential.setType(Arrays.asList("VerifiableCredential", "TestCredential"));
        credential.setContext("https://www.w3.org/2018/credentials/v1");

        VCCredentialResponseProof proof = new VCCredentialResponseProof();
        proof.setType("Ed25519Signature2020");
        credential.setProof(proof);

        response.setCredential(credential);
        return response;
    }

    @Test(expected = RuntimeException.class)
    public void authorizePresentationNullCredentialThrowsException() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setCredential(null);
        vcCredentialResponse.setFormat(CredentialFormat.LDP_VC.getFormat());

        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();
        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(null), eq(VCCredentialProperties.class))).thenReturn(null);

        presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);
    }

    @Test(expected = VPNotCreatedException.class)
    public void authorizePresentationUnsupportedCredentialFormatThrowsException() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setCredential("dummy");
        vcCredentialResponse.setFormat("unsupported-format");

        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();
        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);

        presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);
    }

    @Test(expected = RuntimeException.class)
    public void authorizePresentationObjectMapperThrowsException() throws Exception {
        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("Ed25519Signature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenThrow(new RuntimeException("Mapping error"));
        presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);
    }

    @Test(expected = NullPointerException.class)
    public void constructPresentationDefinitionNullCredentialCausesNPE() {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setCredential(null);
        vcCredentialResponse.setFormat(CredentialFormat.LDP_VC.getFormat());

        when(objectMapper.convertValue(eq(null), eq(VCCredentialProperties.class))).thenReturn(null);

        presentationService.constructPresentationDefinition(vcCredentialResponse);
    }

    // Test for constructPresentationDefinition with proper null handling
    @Test
    public void constructPresentationDefinitionWithValidCredential() {
        VCCredentialResponse vcCredentialResponse = createLdpVcCredentialResponse();
        VCCredentialProperties credential = (VCCredentialProperties) vcCredentialResponse.getCredential();
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn(credential);

        PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

        assertNotNull(result);
        assertNotNull(result.getId());
        assertEquals(1, result.getInputDescriptors().size());
    }

    @Test
    public void constructPresentationDefinitionUnsupportedFormatReturnsNull() {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setCredential("dummy");
        vcCredentialResponse.setFormat("unsupported-format");

        PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

        assertNotNull(result);
        assertTrue(result.getInputDescriptors().isEmpty());
    }

    @Test
    public void testDirectPostResponseMode() throws Exception {
        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("Ed25519Signature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();
        presentationRequestDTO.setResponseMode("direct_post");
        presentationRequestDTO.setResponseUri("https://verifier.example.com/response");
        presentationRequestDTO.setState("test-state");
        presentationRequestDTO.setNonce("test-nonce");

        Map<String, Object> mockResponse = Map.of("redirect_uri", "https://verifier.example.com/success");

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn((VCCredentialProperties) vcCredentialResponse.getCredential());
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class))).thenReturn(mockResponse);

        String result = presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);

        assertEquals("https://verifier.example.com/success", result);
        verify(restApiClient).postApi(eq("https://verifier.example.com/response"), any(), any(), eq(Map.class));
    }

    @Test
    public void testDirectPostResponseModeWithNoRedirectURIParam() throws Exception {
        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("Ed25519Signature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();
        presentationRequestDTO.setResponseMode("direct_post");
        presentationRequestDTO.setResponseUri("https://verifier.example.com/response");
        presentationRequestDTO.setState("test-state");
        presentationRequestDTO.setNonce("test-nonce");
        presentationRequestDTO.setRedirectUri("");

        Map<String, Object> mockResponse = Map.of("redirect_uri", "https://verifier.example.com/success");

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn((VCCredentialProperties) vcCredentialResponse.getCredential());
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class))).thenReturn(mockResponse);

        String result = presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);

        assertEquals("https://verifier.example.com/success", result);
        verify(restApiClient).postApi(eq("https://verifier.example.com/response"), any(), any(), eq(Map.class));
    }

    @Test(expected = VPNotCreatedException.class)
    public void testSdJwtUnsupportedAlgorithm() throws Exception {
        VCCredentialResponse vcCredentialResponse = createSDJwtCredentialResponse("vc+sd-jwt");
        PresentationRequestDTO presentationRequestDTO = createSDJwtPresentationRequest();
        Map<String, Object> jwtHeaders = Map.of("alg", "RS256", "typ", "JWT"); // Unsupported algorithm

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(String.class)))
                .thenReturn("eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.test.signature");

        try (MockedStatic<JwtUtils> jwtUtilsMock = mockStatic(JwtUtils.class)) {
            jwtUtilsMock.when(() -> parseJwtHeader(anyString())).thenReturn(jwtHeaders);

            presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);
        }
    }

    @Test(expected = VPNotCreatedException.class)
    public void testMissingInputDescriptors() throws Exception {
        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("Ed25519Signature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();

        // Set empty input descriptors list
        PresentationDefinitionDTO presentationDefinition = presentationRequestDTO.getPresentationDefinition();
        presentationDefinition.setInputDescriptors(Arrays.asList());

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);

        presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);
    }

    @Test
    public void testDirectPostResponseModeWithoutRedirectUri() throws Exception {
        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("Ed25519Signature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();
        presentationRequestDTO.setResponseMode("direct_post");
        presentationRequestDTO.setResponseUri("https://verifier.example.com/response");
        presentationRequestDTO.setRedirectUri("https://verifier.example.com/callback");
        presentationRequestDTO.setState("test-state");
        presentationRequestDTO.setNonce("test-nonce");

        // Mock response without redirect_uri
        Map<String, Object> mockResponse = Map.of("status", "success");

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn((VCCredentialProperties) vcCredentialResponse.getCredential());
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class))).thenReturn(mockResponse);

        String result = presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);

        assertEquals("https://verifier.example.com/callback", result);
        verify(restApiClient).postApi(eq("https://verifier.example.com/response"), any(), any(), eq(Map.class));
    }

    @Test
    public void submitErrorToResponseUri_postsErrorAndRedirectsToVerifierRedirectUri() throws Exception {
        Map<String, Object> mockResponse = Map.of("redirect_uri", "https://verifier.example.com/error-page");
        when(restApiClient.postApi(eq("https://verifier.example.com/response"), eq(MediaType.APPLICATION_FORM_URLENCODED), any(), eq(Map.class)))
                .thenReturn(mockResponse);

        String result = presentationService.submitErrorToResponseUri(
                "test-clientId",
                "https://verifier.example.com/response",
                "https://verifier.example.com/callback",
                "test-state",
                ErrorConstants.URI_TOO_LONG.getErrorCode(),
                ErrorConstants.URI_TOO_LONG.getErrorMessage());

        assertEquals("https://verifier.example.com/error-page", result);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<MultiValueMap<String, String>> body = ArgumentCaptor.forClass(MultiValueMap.class);
        verify(restApiClient).postApi(eq("https://verifier.example.com/response"), eq(MediaType.APPLICATION_FORM_URLENCODED), body.capture(), eq(Map.class));
        assertEquals(ErrorConstants.URI_TOO_LONG.getErrorCode(), body.getValue().getFirst("error"));
        assertEquals(ErrorConstants.URI_TOO_LONG.getErrorMessage(), body.getValue().getFirst("error_description"));
        assertEquals("test-state", body.getValue().getFirst("state"));
    }

    @Test
    public void submitErrorToResponseUri_usesRequestRedirectUriWhenVerifierOmitsIt() throws Exception {
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class))).thenReturn(Map.of("status", "error"));

        String result = presentationService.submitErrorToResponseUri(
                "test-clientId",
                "https://verifier.example.com/response",
                "https://verifier.example.com/callback",
                null,
                ErrorConstants.RESOURCE_EXPIRED.getErrorCode(),
                ErrorConstants.RESOURCE_EXPIRED.getErrorMessage());

        assertEquals("https://verifier.example.com/callback", result);
    }

    @Test
    public void should_fallBackToRequestRedirectUri_when_verifierRedirectIsUntrusted() throws Exception {
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class)))
                .thenReturn(Map.of("redirect_uri", "https://evil.example/phish"));

        assertEquals("https://verifier.example.com/callback",
                presentationService.submitErrorToResponseUri(
                        "test-clientId",
                        "https://verifier.example.com/response",
                        "https://verifier.example.com/callback",
                        null,
                        ErrorConstants.URI_TOO_LONG.getErrorCode(),
                        ErrorConstants.URI_TOO_LONG.getErrorMessage()));
    }

    @Test
    public void should_returnNull_when_verifierAndRequestRedirectAreUntrusted() throws Exception {
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class)))
                .thenReturn(Map.of("redirect_uri", "https://evil.example/phish"));

        assertNull(presentationService.submitErrorToResponseUri(
                "test-clientId",
                "https://verifier.example.com/response",
                "https://evil.example/callback",
                null,
                ErrorConstants.URI_TOO_LONG.getErrorCode(),
                ErrorConstants.URI_TOO_LONG.getErrorMessage()));
    }

    @Test
    public void should_returnRedirectUri_when_receivedUriPathMatchesRegisteredUri() throws Exception {
        String receivedUriPath = "https://test-redirectUri";
        when(verifierService.getVerifierByClientId("test-clientId")).thenReturn(Optional.of(
                VerifierDTO.builder()
                        .clientId("test-clientId")
                        .redirectUris(List.of(receivedUriPath))
                        .build()));

        assertEquals(receivedUriPath,
                presentationService.validateRedirectUri("test-clientId", receivedUriPath));
    }

    @Test
    public void should_returnRedirectUri_when_receivedUriPathEqualsRegisteredUriIgnoringFragment() throws Exception {
        String receivedUriPath = "https://injiverify.dev.mosip.net/v1/verify";
        String redirectUri = receivedUriPath + "#response_code=091535f699ea575c7937fa5f0f454aee";
        when(verifierService.getVerifierByClientId("injiverify.dev.mosip.net")).thenReturn(Optional.of(
                VerifierDTO.builder()
                        .clientId("injiverify.dev.mosip.net")
                        .redirectUris(List.of(receivedUriPath))
                        .build()));

        assertEquals(redirectUri,
                presentationService.validateRedirectUri("injiverify.dev.mosip.net", redirectUri));
    }

    @Test
    public void should_returnRedirectUri_when_receivedUriPathEqualsRegisteredUriIgnoringQueryAndFragment() throws Exception {
        String receivedUriPath = "https://injiverify.collab.mosip.net/v1/verify";
        String redirectUri = receivedUriPath + "?state=abc#response_code=798789jkh89y867";
        when(verifierService.getVerifierByClientId("injiverify.collab.mosip.net")).thenReturn(Optional.of(
                VerifierDTO.builder()
                        .clientId("injiverify.collab.mosip.net")
                        .redirectUris(List.of(receivedUriPath))
                        .build()));

        assertEquals(redirectUri,
                presentationService.validateRedirectUri("injiverify.collab.mosip.net", redirectUri));
    }

    @Test
    public void should_returnRedirectUri_when_receivedUriPathOmitsRegisteredTrailingSlash() throws Exception {
        String registeredRedirectUri = "https://injiverify.dev-int-inji.mosip.net/";
        String redirectUri = "https://injiverify.dev-int-inji.mosip.net";
        when(verifierService.getVerifierByClientId("injiverify.dev-int-inji.mosip.net")).thenReturn(Optional.of(
                VerifierDTO.builder()
                        .clientId("injiverify.dev-int-inji.mosip.net")
                        .redirectUris(List.of(registeredRedirectUri))
                        .build()));

        assertEquals(redirectUri,
                presentationService.validateRedirectUri("injiverify.dev-int-inji.mosip.net", redirectUri));
    }

    @Test
    public void should_returnNull_when_receivedUriPathDoesNotMatchRegisteredUri() throws Exception {
        when(verifierService.getVerifierByClientId("test-clientId")).thenReturn(Optional.of(
                VerifierDTO.builder()
                        .clientId("test-clientId")
                        .redirectUris(List.of("https://test-redirectUri"))
                        .build()));
        when(verifierService.getVerifierByClientId("callback-client")).thenReturn(Optional.of(
                VerifierDTO.builder()
                        .clientId("callback-client")
                        .redirectUris(List.of("https://verifier.example/app/callback"))
                        .build()));

        assertNull(presentationService.validateRedirectUri("test-clientId", "http://test-redirectUri/callback"));
        assertNull(presentationService.validateRedirectUri("test-clientId", "https://evil.example/phish"));
        assertNull(presentationService.validateRedirectUri("callback-client",
                "https://verifier.example/other#response_code=abc"));
    }

    @Test
    public void should_returnRedirectUri_when_receivedUriPathContainsDotDotAndMatchesRegisteredUri() throws Exception {
        String receivedUriPath = "https://verifier.example/app/../admin";
        when(verifierService.getVerifierByClientId("callback-client")).thenReturn(Optional.of(
                VerifierDTO.builder()
                        .clientId("callback-client")
                        .redirectUris(List.of(receivedUriPath))
                        .build()));

        assertEquals(receivedUriPath, presentationService.validateRedirectUri("callback-client", receivedUriPath));
    }

    @Test
    public void should_returnNull_when_redirectUriIsBlank() {
        assertNull(presentationService.validateRedirectUri("test-clientId", "  "));
        assertNull(presentationService.validateRedirectUri("test-clientId", null));
    }

    @Test
    public void should_returnRedirectUri_when_aLaterRegisteredUriMatches() throws Exception {
        String receivedUriPath = "https://test-redirectUri";
        when(verifierService.getVerifierByClientId("test-clientId")).thenReturn(Optional.of(
                VerifierDTO.builder()
                        .clientId("test-clientId")
                        .redirectUris(List.of("//other.example/", receivedUriPath))
                        .build()));

        assertEquals(receivedUriPath,
                presentationService.validateRedirectUri("test-clientId", receivedUriPath));
    }

    @Test
    public void should_returnNull_when_clientIsUnknown() throws Exception {
        when(verifierService.getVerifierByClientId("unknown-client")).thenReturn(Optional.empty());

        assertNull(presentationService.validateRedirectUri("unknown-client", "https://test-redirectUri"));
    }

    @Test
    public void should_returnNull_when_trustedVerifiersCannotBeLoaded() throws Exception {
        when(verifierService.getVerifierByClientId("test-clientId")).thenThrow(new RuntimeException("load failed"));

        assertNull(presentationService.validateRedirectUri("test-clientId", "https://test-redirectUri"));
    }

    @Test(expected = VPNotCreatedException.class)
    public void testDirectPostResponseModeWithException() throws Exception {
        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("Ed25519Signature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();
        presentationRequestDTO.setResponseMode("direct_post");
        presentationRequestDTO.setResponseUri("https://verifier.example.com/response");
        presentationRequestDTO.setState("test-state");
        presentationRequestDTO.setNonce("test-nonce");

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn((VCCredentialProperties) vcCredentialResponse.getCredential());
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class)))
                .thenThrow(new RuntimeException("Network error"));

        presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);
    }

    @Test
    public void testConstructPresentationDefinitionForSdJwtWithMapType() {
        VCCredentialResponse vcCredentialResponse = createSDJwtCredentialResponse("dc+sd-jwt");

        // Create complex type structure with Map containing _value
        Map<String, Object> typeMap = new HashMap<>();
        typeMap.put("_value", "TestCredential");

        Map<String, Object> jwtPayload = Map.of("type", Arrays.asList("VerifiableCredential", typeMap));
        Map<String, Object> jwtHeaders = Map.of("alg", "ES256", "typ", "JWT");

        try (MockedStatic<JwtUtils> jwtUtilsMock = mockStatic(JwtUtils.class)) {
            jwtUtilsMock.when(() -> JwtUtils.extractJwtPayloadFromSdJwt(anyString())).thenReturn(jwtPayload);
            jwtUtilsMock.when(() -> JwtUtils.parseJwtHeader(anyString())).thenReturn(jwtHeaders);

            PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

            assertNotNull(result);
            assertEquals(1, result.getInputDescriptors().size());
            assertTrue(result.getInputDescriptors().get(0).getFormat().containsKey("dc+sd-jwt"));

            // Verify the filter pattern is set to the extracted type
            InputDescriptorDTO inputDescriptor = result.getInputDescriptors().get(0);
            FieldDTO field = inputDescriptor.getConstraints().getFields()[0];
            assertEquals("TestCredential", field.getFilter().getPattern());
        }
    }

    @Test
    public void testConstructPresentationDefinitionForSdJwtWithStringType() {
        VCCredentialResponse vcCredentialResponse = createSDJwtCredentialResponse("vc+sd-jwt");

        // Create simple type structure with String
        Map<String, Object> jwtPayload = Map.of("type", Arrays.asList("VerifiableCredential", "TestCredential"));
        Map<String, Object> jwtHeaders = Map.of("alg", "ES256", "typ", "JWT");

        try (MockedStatic<JwtUtils> jwtUtilsMock = mockStatic(JwtUtils.class)) {
            jwtUtilsMock.when(() -> JwtUtils.extractJwtPayloadFromSdJwt(anyString())).thenReturn(jwtPayload);
            jwtUtilsMock.when(() -> JwtUtils.parseJwtHeader(anyString())).thenReturn(jwtHeaders);

            PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

            assertNotNull(result);
            assertEquals(1, result.getInputDescriptors().size());
            assertTrue(result.getInputDescriptors().get(0).getFormat().containsKey("vc+sd-jwt"));

            // Verify the filter pattern is set to the extracted type
            InputDescriptorDTO inputDescriptor = result.getInputDescriptors().get(0);
            FieldDTO field = inputDescriptor.getConstraints().getFields()[0];
            assertEquals("TestCredential", field.getFilter().getPattern());
        }
    }

    @Test
    public void testConstructPresentationDefinitionForSdJwtWithNullType() {
        VCCredentialResponse vcCredentialResponse = createSDJwtCredentialResponse("vc+sd-jwt");

        // Create payload with null type using HashMap to allow null values
        Map<String, Object> jwtPayload = new HashMap<>();
        jwtPayload.put("type", null);
        Map<String, Object> jwtHeaders = Map.of("alg", "ES256", "typ", "JWT");

        try (MockedStatic<JwtUtils> jwtUtilsMock = mockStatic(JwtUtils.class)) {
            jwtUtilsMock.when(() -> JwtUtils.extractJwtPayloadFromSdJwt(anyString())).thenReturn(jwtPayload);
            jwtUtilsMock.when(() -> JwtUtils.parseJwtHeader(anyString())).thenReturn(jwtHeaders);

            PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

            assertNotNull(result);
            assertEquals(1, result.getInputDescriptors().size());
            assertTrue(result.getInputDescriptors().get(0).getFormat().containsKey("vc+sd-jwt"));

            // Verify the filter pattern is null when type is null
            InputDescriptorDTO inputDescriptor = result.getInputDescriptors().get(0);
            FieldDTO field = inputDescriptor.getConstraints().getFields()[0];
            assertNull(field.getFilter().getPattern());
        }
    }

    @Test
    public void testConstructPresentationDefinitionForSdJwtWithEmptyTypeList() {
        VCCredentialResponse vcCredentialResponse = createSDJwtCredentialResponse("dc+sd-jwt");

        // Create payload with empty type list
        Map<String, Object> jwtPayload = Map.of("type", Arrays.asList());
        Map<String, Object> jwtHeaders = Map.of("alg", "ES256", "typ", "JWT");

        try (MockedStatic<JwtUtils> jwtUtilsMock = mockStatic(JwtUtils.class)) {
            jwtUtilsMock.when(() -> JwtUtils.extractJwtPayloadFromSdJwt(anyString())).thenReturn(jwtPayload);
            jwtUtilsMock.when(() -> JwtUtils.parseJwtHeader(anyString())).thenReturn(jwtHeaders);

            PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

            assertNotNull(result);
            assertEquals(1, result.getInputDescriptors().size());
            assertTrue(result.getInputDescriptors().get(0).getFormat().containsKey("dc+sd-jwt"));

            // Verify the filter pattern is null when type list is empty
            InputDescriptorDTO inputDescriptor = result.getInputDescriptors().get(0);
            FieldDTO field = inputDescriptor.getConstraints().getFields()[0];
            assertNull(field.getFilter().getPattern());
        }
    }

    @Test
    public void testConstructPresentationDefinitionForSdJwtWithMapTypeNullValue() {
        VCCredentialResponse vcCredentialResponse = createSDJwtCredentialResponse("vc+sd-jwt");

        // Create complex type structure with Map containing null _value
        Map<String, Object> typeMap = new HashMap<>();
        typeMap.put("_value", null);

        Map<String, Object> jwtPayload = Map.of("type", Arrays.asList("VerifiableCredential", typeMap));
        Map<String, Object> jwtHeaders = Map.of("alg", "ES256", "typ", "JWT");

        try (MockedStatic<JwtUtils> jwtUtilsMock = mockStatic(JwtUtils.class)) {
            jwtUtilsMock.when(() -> JwtUtils.extractJwtPayloadFromSdJwt(anyString())).thenReturn(jwtPayload);
            jwtUtilsMock.when(() -> JwtUtils.parseJwtHeader(anyString())).thenReturn(jwtHeaders);

            PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

            assertNotNull(result);
            assertEquals(1, result.getInputDescriptors().size());
            assertTrue(result.getInputDescriptors().get(0).getFormat().containsKey("vc+sd-jwt"));

            // Verify the filter pattern is null when _value is null
            InputDescriptorDTO inputDescriptor = result.getInputDescriptors().get(0);
            FieldDTO field = inputDescriptor.getConstraints().getFields()[0];
            assertNull(field.getFilter().getPattern());
        }
    }

    @Test
    public void testDirectPostResponseModeWithEmptyRedirectUri() throws Exception {
        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("Ed25519Signature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTOWithEmptyRedirectURI();
        presentationRequestDTO.setResponseMode("direct_post");
        presentationRequestDTO.setResponseUri("https://verifier.example.com/response");
        presentationRequestDTO.setState("test-state");
        presentationRequestDTO.setNonce("test-nonce");

        // Mock response with empty redirect_uri
        Map<String, Object> mockResponse = Map.of("redirect_uri", "");

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn((VCCredentialProperties) vcCredentialResponse.getCredential());
        when(restApiClient.postApi(anyString(), any(), any(), eq(Map.class))).thenReturn(mockResponse);

        VPNotCreatedException exception = assertThrows(VPNotCreatedException.class,
                () -> presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23));

        assertEquals(
                ErrorConstants.INVALID_REQUEST.getErrorCode() + " --> " + ErrorConstants.INVALID_REQUEST.getErrorMessage(),
                exception.getMessage());
        verify(restApiClient).postApi(eq("https://verifier.example.com/response"), any(), any(), eq(Map.class));
    }

    @Test
    public void testAuthorizePresentationWithJsonProcessingException() throws Exception {
        VCCredentialResponse vcCredentialResponse = TestUtilities.getVCCredentialResponseDTO("Ed25519Signature2020");
        PresentationRequestDTO presentationRequestDTO = TestUtilities.getPresentationRequestDTO();

        when(dataShareService.downloadCredentialFromDataShare(eq(presentationRequestDTO))).thenReturn(vcCredentialResponse);
        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn((VCCredentialProperties) vcCredentialResponse.getCredential());

        // Mock objectMapper.writeValueAsString to throw JsonProcessingException
        when(objectMapper.writeValueAsString(any())).thenThrow(new JsonProcessingException("JSON processing error") {});

        // Act & Assert
        VPNotCreatedException exception = assertThrows(VPNotCreatedException.class, () -> {
            presentationService.processVPRequest(presentationRequestDTO, SpecVersion.DRAFT_23);
        });

        assertEquals(ErrorConstants.INVALID_REQUEST.getErrorCode() + " --> " + ErrorConstants.INVALID_REQUEST.getErrorMessage(), exception.getMessage());
    }

    // Tests for rejectVerifier removed - method moved to WalletPresentationService

    @Test
    public void constructPresentationDefinitionWithRenderMethod() throws Exception{
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.LDP_VC.getFormat());

        Map<String, Object> template = Map.of(
            "id", "https://degree.example/credential-templates/bachelors",
            "mediaType", "image/svg+xml",
            "digestMultibase", "zQmerWC85Wg6wFl9znFCwYxApG270iEu5h6JqWAPdhyxz2dR"
        );
        Map<String, Object> renderMethod = Map.of(
            "type", "TemplateRenderMethod",
            "renderSuite", "svg-mustache",
            "template", template
        );

        VCCredentialProperties credential = new VCCredentialProperties();
        credential.setType(Arrays.asList("VerifiableCredential", "TestCredential"));
        credential.setContext("https://www.w3.org/2018/credentials/v2");
        credential.setRenderMethod(renderMethod);
        VCCredentialResponseProof proof = new VCCredentialResponseProof();
        proof.setType("Ed25519Signature2020");
        credential.setProof(proof);

        vcCredentialResponse.setCredential(credential);

        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn(credential);

        PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

        assertNotNull(result);

        ObjectMapper mapper = new ObjectMapper();
        String json = mapper.writeValueAsString(credential);
        assertTrue(json.contains("renderMethod"));
    }

    @Test
    public void constructPresentationDefinitionWithoutRenderMethod() throws Exception {
        VCCredentialResponse vcCredentialResponse = new VCCredentialResponse();
        vcCredentialResponse.setFormat(CredentialFormat.LDP_VC.getFormat());

        VCCredentialProperties credential = new VCCredentialProperties();
        credential.setType(Arrays.asList("VerifiableCredential", "TestCredential"));
        credential.setContext("https://www.w3.org/2018/credentials/v2");
        // renderMethod not set
        VCCredentialResponseProof proof = new VCCredentialResponseProof();
        proof.setType("Ed25519Signature2020");
        credential.setProof(proof);

        vcCredentialResponse.setCredential(credential);

        when(objectMapper.convertValue(eq(vcCredentialResponse.getCredential()), eq(VCCredentialProperties.class)))
                .thenReturn(credential);

        PresentationDefinitionDTO result = presentationService.constructPresentationDefinition(vcCredentialResponse);

        assertNotNull(result);

        //Not mocking the ObjectMapper here to test the actual serialization : renderMethod should be absent
        ObjectMapper mapper = new ObjectMapper();
        String json = mapper.writeValueAsString(credential);
        assertFalse(json.contains("renderMethod"));
    }
}