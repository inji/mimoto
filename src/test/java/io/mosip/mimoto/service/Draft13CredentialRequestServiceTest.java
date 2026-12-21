package io.mosip.mimoto.service;

import io.mosip.mimoto.dto.IssuerDTO;
import io.mosip.mimoto.dto.mimoto.CredentialIssuerWellKnownResponse;
import io.mosip.mimoto.dto.mimoto.CredentialsSupportedResponse;
import io.mosip.mimoto.dto.mimoto.Draft13VCCredentialRequest;
import io.mosip.mimoto.exception.InvalidRequestException;
import io.mosip.mimoto.util.BindingMethodUtil;
import io.mosip.mimoto.util.Draft13CredentialRequestBuilder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class Draft13CredentialRequestServiceTest {

    private static final String CREDENTIAL_CONFIG_ID = "config-1";

    @Mock
    private Draft13CredentialRequestBuilder draft13CredentialRequestBuilder;
    @Mock
    private KeyPairRetrievalService keyPairService;
    @Mock
    private BindingMethodUtil bindingMethodUtil;

    private Draft13CredentialRequestService service;
    private IssuerDTO issuerDTO;
    private CredentialIssuerWellKnownResponse wellKnownResponse;
    private CredentialsSupportedResponse credentialsSupportedResponse;

    @BeforeEach
    void setUp() {
        service = new Draft13CredentialRequestService(draft13CredentialRequestBuilder, keyPairService, bindingMethodUtil);
        ReflectionTestUtils.setField(service, "signingAlgorithmsPriorityOrder", "ED25519,ES256K,ES256,RS256");

        issuerDTO = new IssuerDTO();
        issuerDTO.setIssuer_id("issuer-123");
        issuerDTO.setClient_id("client-123");

        // No cryptographic binding / proof types => proof is not required
        credentialsSupportedResponse = new CredentialsSupportedResponse();
        credentialsSupportedResponse.setFormat("ldp_vc");

        wellKnownResponse = new CredentialIssuerWellKnownResponse();
        wellKnownResponse.setCredentialIssuer("https://example-issuer.com");
        wellKnownResponse.setCredentialConfigurationsSupported(Map.of(CREDENTIAL_CONFIG_ID, credentialsSupportedResponse));
    }

    @Test
    void shouldThrowInvalidRequestExceptionWhenCredentialConfigurationIdIsNotSupported() {
        InvalidRequestException exception = assertThrows(InvalidRequestException.class, () ->
                service.buildRequest(issuerDTO, "UnsupportedCredentialId", wellKnownResponse, "nonce", null, null, false));

        assertEquals("invalid_request", exception.getErrorCode());
        assertTrue(exception.getMessage().contains("Unsupported credential_configuration_id: UnsupportedCredentialId"));
        verifyNoInteractions(draft13CredentialRequestBuilder, keyPairService);
    }

    @Test
    void shouldThrowInvalidRequestExceptionWhenCredentialConfigurationsSupportedIsNull() {
        wellKnownResponse.setCredentialConfigurationsSupported(null);

        assertThrows(InvalidRequestException.class, () ->
                service.buildRequest(issuerDTO, CREDENTIAL_CONFIG_ID, wellKnownResponse, "nonce", null, null, false));

        verifyNoInteractions(draft13CredentialRequestBuilder, keyPairService);
    }

    @Test
    void shouldBuildRequestWithoutProofForSupportedCredentialConfigurationId() throws Exception {
        Draft13VCCredentialRequest expected = Draft13VCCredentialRequest.builder().format("ldp_vc").build();
        when(draft13CredentialRequestBuilder.buildCredentialRequest("ldp_vc", null, credentialsSupportedResponse))
                .thenReturn(expected);

        Draft13VCCredentialRequest result = service.buildRequest(issuerDTO, CREDENTIAL_CONFIG_ID, wellKnownResponse, "nonce", null, null, false);

        assertSame(expected, result);
    }
}



