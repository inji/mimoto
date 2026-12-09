package io.mosip.mimoto.service;

import io.mosip.mimoto.dto.IssuerDTO;
import io.mosip.mimoto.dto.idp.TokenResponseDTO;
import io.mosip.mimoto.dto.mimoto.CredentialIssuerWellKnownResponse;
import io.mosip.mimoto.dto.mimoto.Draft13VCCredentialRequest;
import io.mosip.mimoto.dto.mimoto.VCCredentialResponse;
import io.mosip.mimoto.dto.mimoto.VerifiableCredentialResponse;
import io.mosip.mimoto.exception.CredentialProcessingException;
import io.mosip.mimoto.exception.ExternalServiceUnavailableException;
import io.mosip.mimoto.exception.InvalidCredentialResourceException;
import io.mosip.mimoto.exception.InvalidRequestException;
import io.mosip.mimoto.service.impl.Draft13VCDownloadHandler;
import io.mosip.mimoto.util.CredentialApiClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;

import io.mosip.mimoto.constant.CredentialFormat;
import io.mosip.mimoto.dto.mimoto.CredentialsSupportedResponse;

import java.util.Map;

import static io.mosip.mimoto.util.TestUtilities.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class Draft13VCDownloadHandlerTest {

    @Mock
    private Draft13CredentialRequestService credentialRequestService;

    @Mock
    private CredentialApiClient credentialApiClient;

    @InjectMocks
    private Draft13VCDownloadHandler handler;

    private IssuerDTO issuerDTO;
    private CredentialIssuerWellKnownResponse wellKnownResponse;
    private TokenResponseDTO tokenResponse;

    @BeforeEach
    void setUp() {
        issuerDTO = new IssuerDTO();
        issuerDTO.setIssuer_id("issuer-123");

        CredentialsSupportedResponse credentialsSupportedResponse = getCredentialSupportedResponse("config-1", CredentialFormat.LDP_VC.getFormat());
        wellKnownResponse = new CredentialIssuerWellKnownResponse();
        wellKnownResponse.setCredentialEndPoint("https://example.com/credential");
        wellKnownResponse.setCredentialConfigurationsSupported(Map.of("config-1", credentialsSupportedResponse));

        tokenResponse = new TokenResponseDTO();
        tokenResponse.setC_nonce("nonce-123");
        tokenResponse.setAccess_token("valid-access-token");
    }

    @Test
    void shouldReturnVCCredentialResponseWhenDownloadCredentialIsSuccessful() throws Exception {
        String credentialConfigurationId = "config-1";
        String walletId = "wallet-1";
        String base64Key = "base64-key";
        boolean isLoginFlow = false;

        Draft13VCCredentialRequest request = getVCCredentialRequestDTO();
        request.setFormat(CredentialFormat.LDP_VC.getFormat());

        when(credentialRequestService.buildRequest(eq(issuerDTO), eq(credentialConfigurationId),
                eq(wellKnownResponse), eq(tokenResponse.getC_nonce()), eq(walletId), eq(base64Key), eq(isLoginFlow)))
                .thenReturn(request);

        VerifiableCredentialResponse mockResponse = new VerifiableCredentialResponse();
        mockResponse.setCredential("mock-credential-data");

        when(credentialApiClient.postCredentialApi(
                eq("https://example.com/credential"),
                eq(MediaType.APPLICATION_JSON),
                eq(request),
                eq(VerifiableCredentialResponse.class),
                eq("valid-access-token"),
                isNull(),
                isNull()
        )).thenReturn(mockResponse);

        VCCredentialResponse result = handler.downloadCredential(
                issuerDTO, credentialConfigurationId, wellKnownResponse, tokenResponse, walletId, base64Key, isLoginFlow, null);

        assertNotNull(result);
        assertEquals(request.getFormat(), result.getFormat());
        assertEquals(mockResponse.getCredential(), result.getCredential());
    }

    @Test
    void shouldThrowCredentialProcessingExceptionWhenBuildRequestFails() throws Exception {
        String credentialConfigurationId = "config-1";
        String walletId = "wallet-1";
        String base64Key = "base64-key";
        boolean isLoginFlow = false;

        when(credentialRequestService.buildRequest(any(), anyString(), any(), anyString(), anyString(), anyString(), anyBoolean()))
                .thenThrow(new RuntimeException("Build failed"));

        assertThrows(CredentialProcessingException.class, () ->
            handler.downloadCredential(issuerDTO, credentialConfigurationId, wellKnownResponse, tokenResponse, walletId, base64Key, isLoginFlow, null)
        );
    }

    @Test
    void shouldThrowInvalidRequestExceptionWhenCredentialConfigurationIdIsNotSupported() {
        InvalidRequestException exception = assertThrows(InvalidRequestException.class, () ->
                handler.downloadCredential(issuerDTO, "UnsupportedCredentialId", wellKnownResponse, tokenResponse, "wallet-1", "base64-key", false, null));

        assertEquals("invalid_request", exception.getErrorCode());
        assertTrue(exception.getMessage().contains("Unsupported credential_configuration_id: UnsupportedCredentialId"));
        verifyNoInteractions(credentialRequestService, credentialApiClient);
    }

    @Test
    void shouldThrowInvalidRequestExceptionWhenCredentialConfigurationIdIsNull() {
        assertThrows(InvalidRequestException.class, () ->
                handler.downloadCredential(issuerDTO, null, wellKnownResponse, tokenResponse, "wallet-1", "base64-key", false, null));

        verifyNoInteractions(credentialRequestService, credentialApiClient);
    }

    @Test
    void shouldThrowInvalidRequestExceptionWhenCredentialConfigurationsSupportedIsNull() {
        wellKnownResponse.setCredentialConfigurationsSupported(null);

        assertThrows(InvalidRequestException.class, () ->
                handler.downloadCredential(issuerDTO, "config-1", wellKnownResponse, tokenResponse, "wallet-1", "base64-key", false, null));

        verifyNoInteractions(credentialRequestService, credentialApiClient);
    }

    @Test
    void shouldRethrowInvalidRequestExceptionFromRequestServiceWithoutWrapping() throws Exception {
        when(credentialRequestService.buildRequest(any(), anyString(), any(), anyString(), anyString(), anyString(), anyBoolean()))
                .thenThrow(new InvalidRequestException("invalid_request", "Unsupported credential_configuration_id: x"));

        assertThrows(InvalidRequestException.class, () ->
                handler.downloadCredential(issuerDTO, "config-1", wellKnownResponse, tokenResponse, "wallet-1", "base64-key", false, null));
    }

    @Test
    void shouldThrowExternalServiceUnavailableExceptionWhenRestApiReturnsNull() throws Exception {
        String credentialConfigurationId = "config-1";
        String walletId = "wallet-1";
        String base64Key = "base64-key";
        boolean isLoginFlow = false;

        Draft13VCCredentialRequest request = getVCCredentialRequestDTO();
        request.setFormat(CredentialFormat.LDP_VC.getFormat());

        when(credentialRequestService.buildRequest(eq(issuerDTO), eq(credentialConfigurationId),
                eq(wellKnownResponse), eq(tokenResponse.getC_nonce()), eq(walletId), eq(base64Key), eq(isLoginFlow)))
                .thenReturn(request);

        when(credentialApiClient.postCredentialApi(
                eq("https://example.com/credential"),
                eq(MediaType.APPLICATION_JSON),
                eq(request),
                eq(VerifiableCredentialResponse.class),
                eq("valid-access-token"),
                isNull(),
                isNull()
        )).thenReturn(null);

        ExternalServiceUnavailableException exception = assertThrows(
                ExternalServiceUnavailableException.class,
                () -> handler.downloadCredential(issuerDTO, credentialConfigurationId, wellKnownResponse, tokenResponse, walletId, base64Key, isLoginFlow, null)
        );

        assertTrue(exception.getMessage().contains("Unable to download credential from issuerId"));
    }

    @Test
    void shouldThrowInvalidCredentialResourceExceptionWhenRestApiReturnsResponseWithNullCredential() throws Exception {
        String credentialConfigurationId = "config-1";
        String walletId = "wallet-1";
        String base64Key = "base64-key";
        boolean isLoginFlow = false;

        Draft13VCCredentialRequest request = getVCCredentialRequestDTO();
        request.setFormat(CredentialFormat.LDP_VC.getFormat());

        when(credentialRequestService.buildRequest(eq(issuerDTO), eq(credentialConfigurationId),
                eq(wellKnownResponse), eq(tokenResponse.getC_nonce()), eq(walletId), eq(base64Key), eq(isLoginFlow)))
                .thenReturn(request);

        VerifiableCredentialResponse mockResponse = new VerifiableCredentialResponse();
        mockResponse.setCredential(null);

        when(credentialApiClient.postCredentialApi(
                eq("https://example.com/credential"),
                eq(MediaType.APPLICATION_JSON),
                eq(request),
                eq(VerifiableCredentialResponse.class),
                eq("valid-access-token"),
                isNull(),
                isNull()
        )).thenReturn(mockResponse);

        InvalidCredentialResourceException exception = assertThrows(
                InvalidCredentialResourceException.class,
                () -> handler.downloadCredential(issuerDTO, credentialConfigurationId, wellKnownResponse, tokenResponse, walletId, base64Key, isLoginFlow, null)
        );

        assertTrue(exception.getMessage().contains("Credential response did not contain a credential"));
    }

    @Test
    void shouldThrowInvalidRequestExceptionWhenIssuerReturnsError() throws Exception {
        String credentialConfigurationId = "config-1";
        String walletId = "wallet-1";
        String base64Key = "base64-key";
        boolean isLoginFlow = false;

        Draft13VCCredentialRequest request = getVCCredentialRequestDTO();
        request.setFormat(CredentialFormat.LDP_VC.getFormat());

        when(credentialRequestService.buildRequest(eq(issuerDTO), eq(credentialConfigurationId),
                eq(wellKnownResponse), eq(tokenResponse.getC_nonce()), eq(walletId), eq(base64Key), eq(isLoginFlow)))
                .thenReturn(request);

        VerifiableCredentialResponse mockResponse = new VerifiableCredentialResponse();
        mockResponse.setError("ERROR_FETCHING_IDENTITY_DATA");
        mockResponse.setErrorDescription("ERROR_FETCHING_IDENTITY_DATA");

        when(credentialApiClient.postCredentialApi(
                eq("https://example.com/credential"),
                eq(MediaType.APPLICATION_JSON),
                eq(request),
                eq(VerifiableCredentialResponse.class),
                eq("valid-access-token"),
                isNull(),
                isNull()
        )).thenReturn(mockResponse);

        InvalidRequestException exception = assertThrows(
                InvalidRequestException.class,
                () -> handler.downloadCredential(issuerDTO, credentialConfigurationId, wellKnownResponse, tokenResponse, walletId, base64Key, isLoginFlow, null)
        );

        assertTrue(exception.getMessage().contains("ERROR_FETCHING_IDENTITY_DATA"));
    }

    @Test
    void shouldThrowExternalServiceUnavailableExceptionWhenRestApiThrowsException() throws Exception {
        String credentialConfigurationId = "config-1";
        String walletId = "wallet-1";
        String base64Key = "base64-key";
        boolean isLoginFlow = false;

        Draft13VCCredentialRequest request = getVCCredentialRequestDTO();
        request.setFormat(CredentialFormat.LDP_VC.getFormat());

        when(credentialRequestService.buildRequest(eq(issuerDTO), eq(credentialConfigurationId),
                eq(wellKnownResponse), eq(tokenResponse.getC_nonce()), eq(walletId), eq(base64Key), eq(isLoginFlow)))
                .thenReturn(request);

        when(credentialApiClient.postCredentialApi(anyString(), any(), any(), any(), anyString(), isNull(), isNull()))
                .thenThrow(new RuntimeException("API down"));

        ExternalServiceUnavailableException exception = assertThrows(
                ExternalServiceUnavailableException.class,
                () -> handler.downloadCredential(issuerDTO, credentialConfigurationId, wellKnownResponse, tokenResponse, walletId, base64Key, isLoginFlow, null)
        );

        assertTrue(exception.getMessage().contains("Unable to download credential from issuerId"));
    }
}