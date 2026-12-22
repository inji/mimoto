package io.mosip.mimoto.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.mosip.mimoto.dto.DecryptedCredentialDTO;
import io.mosip.mimoto.dto.IssuerDTO;
import org.springframework.mock.web.MockHttpSession;
import io.mosip.mimoto.dto.mimoto.*;
import io.mosip.mimoto.dto.resident.WalletCredentialResponseDTO;
import io.mosip.mimoto.exception.*;
import io.mosip.mimoto.model.CredentialMetadata;
import io.mosip.mimoto.model.CredentialStatusCheck;
import io.mosip.mimoto.model.VerifiableCredential;
import io.mosip.mimoto.repository.WalletCredentialsRepository;
import io.mosip.mimoto.service.CredentialVerifierService;
import io.mosip.mimoto.service.impl.WalletCredentialServiceImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static io.mosip.mimoto.exception.ErrorConstants.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
public class WalletCredentialServiceTest {

    @InjectMocks
    private WalletCredentialServiceImpl walletCredentialService;

    @Mock
    private WalletCredentialsRepository walletCredentialsRepository;

    @Mock
    private IssuersService issuersService;

    @Mock
    private ObjectMapper objectMapper;

    @Mock
    private CredentialService credentialService;

    @Mock
    private CredentialVerifierService credentialVerifierService;

    @Mock
    private CredentialPDFGeneratorService credentialPDFGeneratorService;

    @Mock
    private DataProtectionService dataProtectionService;

    private final String walletId = "wallet123";
    private final String issuerId = "issuer123";
    private final String credentialType = "CredentialType1";
    private final String credentialId = "cred123";
    private final String base64Key = "ZHVtbXlrZXkxMjM0NTY3OA=="; // Base64 of "dummykey12345678"
    private final String locale = "en";
    private final String code = "auth-code";
    private final String state = "oauth-state";
    private final MockHttpSession httpSession = new MockHttpSession();
    private VerifiableCredential verifiableCredential;
    private IssuerConfig issuerConfig;
    
    private VerifiableCredential testCredential1;
    private VerifiableCredential testCredential2;
    private VCCredentialResponse testVcResponse1;
    private VCCredentialResponse testVcResponse2;

    @BeforeEach
    public void setUp() throws Exception {
        verifiableCredential = new VerifiableCredential();
        verifiableCredential.setId(credentialId);
        verifiableCredential.setWalletId(walletId);
        verifiableCredential.setCredential("encryptedCredential");
        CredentialMetadata metadata = new CredentialMetadata();
        metadata.setIssuerId(issuerId);
        metadata.setCredentialType(credentialType);
        verifiableCredential.setCredentialMetadata(metadata);
        verifiableCredential.setCreatedAt(Instant.now());
        verifiableCredential.setUpdatedAt(Instant.now());

        IssuerDTO issuerDTO = new IssuerDTO();
        issuerDTO.setIssuer_id(issuerId);
        CredentialIssuerWellKnownResponse wellKnownResponse = new CredentialIssuerWellKnownResponse();
        CredentialsSupportedResponse credentialsSupportedResponse = new CredentialsSupportedResponse();
        issuerConfig = new IssuerConfig(issuerDTO, wellKnownResponse, credentialsSupportedResponse);

        ReflectionTestUtils.setField(walletCredentialService, "issuersWithSingleVcLimit", "Mosip");
        
        testCredential1 = createTestCredential("cred1", "issuer1", "type1");
        testCredential2 = createTestCredential("cred2", "issuer2", "type2");
        testVcResponse1 = createTestVCCredentialResponse("type1");
        testVcResponse2 = createTestVCCredentialResponse("type2");
    }

    @Test
    public void shouldDownloadVCAndStoreInDBSuccessfully() throws Exception {
        String mosipIssuerId = "Mosip";
        VerifiableCredentialResponseDTO expectedResponse = new VerifiableCredentialResponseDTO();
        expectedResponse.setCredentialId(credentialId);

        when(walletCredentialsRepository.existsByIssuerIdAndCredentialTypeAndWalletId(mosipIssuerId, credentialType, walletId)).thenReturn(false);
        when(credentialService.downloadCredentialAndStoreInDB(mosipIssuerId, credentialType, walletId, base64Key, locale, code, state, httpSession))
                .thenReturn(expectedResponse);

        VerifiableCredentialResponseDTO actualResponse = walletCredentialService.downloadVCAndStoreInDB(
                mosipIssuerId, credentialType, locale, walletId, base64Key, code, state, httpSession);

        assertEquals(expectedResponse, actualResponse);
        verify(walletCredentialsRepository).existsByIssuerIdAndCredentialTypeAndWalletId(mosipIssuerId, credentialType, walletId);
        verify(credentialService).downloadCredentialAndStoreInDB(mosipIssuerId, credentialType, walletId, base64Key, locale, code, state, httpSession);
    }

    @Test
    public void should_throwDuplicateCredentialException_when_mosipIssuerAlreadyHasCredential() {
        when(walletCredentialsRepository.existsByIssuerIdAndCredentialTypeAndWalletId("Mosip", credentialType, walletId)).thenReturn(true);

        InvalidRequestException exception = assertThrows(InvalidRequestException.class, () ->
                walletCredentialService.downloadVCAndStoreInDB("Mosip", credentialType, locale, walletId, base64Key, code, state, httpSession));

        assertEquals(CREDENTIAL_DOWNLOAD_EXCEPTION.getErrorCode(), exception.getErrorCode());
        assertEquals("credential_download_error --> Duplicate credential for issuer and type", exception.getMessage());
        verify(walletCredentialsRepository).existsByIssuerIdAndCredentialTypeAndWalletId("Mosip", credentialType, walletId);
        verifyNoInteractions(credentialService);
    }

    @Test
    public void shouldFetchAndStoreNonMosipIssuerCredential() throws Exception {
        VerifiableCredentialResponseDTO expectedResponse = new VerifiableCredentialResponseDTO();
        expectedResponse.setCredentialId(credentialId);

        when(credentialService.downloadCredentialAndStoreInDB(issuerId, credentialType, walletId, base64Key, locale, code, state, httpSession))
                .thenReturn(expectedResponse);

        VerifiableCredentialResponseDTO actualResponse = walletCredentialService.downloadVCAndStoreInDB(
                issuerId, credentialType, locale, walletId, base64Key, code, state, httpSession);

        assertEquals(expectedResponse, actualResponse);
        verify(credentialService).downloadCredentialAndStoreInDB(issuerId, credentialType, walletId, base64Key, locale, code, state, httpSession);
    }

    @Test
    public void should_throwExternalServiceUnavailableException_when_credentialServiceIsUnavailable() throws Exception {
        String mosipIssuerId = "Mosip"; // Use Mosip to trigger repository check

        when(walletCredentialsRepository.existsByIssuerIdAndCredentialTypeAndWalletId(mosipIssuerId, credentialType, walletId)).thenReturn(false);
        when(credentialService.downloadCredentialAndStoreInDB(any(), anyString(), anyString(), anyString(), anyString(), any(), any(), any()))
                .thenThrow(new ExternalServiceUnavailableException("SERVICE_UNAVAILABLE", "Service unavailable"));

        ExternalServiceUnavailableException exception = assertThrows(ExternalServiceUnavailableException.class, () ->
                walletCredentialService.downloadVCAndStoreInDB(mosipIssuerId, credentialType, locale, walletId, base64Key, code, state, httpSession));

        assertEquals("SERVICE_UNAVAILABLE", exception.getErrorCode());
        assertEquals("SERVICE_UNAVAILABLE --> Service unavailable", exception.getMessage());
        verify(walletCredentialsRepository).existsByIssuerIdAndCredentialTypeAndWalletId(mosipIssuerId, credentialType, walletId);
        verify(credentialService).downloadCredentialAndStoreInDB(mosipIssuerId, credentialType, walletId, base64Key, locale, code, state, httpSession);
    }

    @Test
    public void shouldFetchAllCredentialsForWalletSuccessfully() throws Exception {
        VerifiableCredentialResponseDTO responseDTO = new VerifiableCredentialResponseDTO();
        responseDTO.setCredentialId(credentialId);

        Instant checkedAt = Instant.parse("2026-11-13T06:56:24.366674Z");
        List<CredentialStatusCheck> statusChecks = List.of(
                new CredentialStatusCheck("revocation", true),
                new CredentialStatusCheck("suspension", true));
        verifiableCredential.setStatusChecks(statusChecks);
        verifiableCredential.setStatusLastCheckedAt(checkedAt);
        verifiableCredential.setExpired(false);
        when(walletCredentialsRepository.findByWalletIdOrderByCreatedAtDesc(walletId)).thenReturn(List.of(verifiableCredential));
        when(issuersService.getIssuerConfig(issuerId, credentialType)).thenReturn(issuerConfig);
        try (MockedStatic<VerifiableCredentialResponseDTO> factoryMock = mockStatic(VerifiableCredentialResponseDTO.class)) {
            factoryMock.when(() -> VerifiableCredentialResponseDTO.fromIssuerConfig(issuerConfig, locale, credentialId))
                    .thenReturn(responseDTO);

            List<VerifiableCredentialResponseDTO> actualCredentials = walletCredentialService.fetchAllCredentialsForWallet(walletId, base64Key, locale);

            assertEquals(1, actualCredentials.size());
            VerifiableCredentialResponseDTO actual = actualCredentials.getFirst();
            assertEquals(credentialId, actual.getCredentialId());
            assertEquals(statusChecks, actual.getStatusChecks());
            assertEquals(checkedAt, actual.getLastCheckedAt());
            assertEquals(false, actual.getIsExpired());
            verify(walletCredentialsRepository).findByWalletIdOrderByCreatedAtDesc(walletId);
            verify(issuersService).getIssuerConfig(issuerId, credentialType);
            factoryMock.verify(() -> VerifiableCredentialResponseDTO.fromIssuerConfig(issuerConfig, locale, credentialId));
        }
    }

    @Test
    public void shouldHandleIssuerConfigFetchFailure() throws Exception {
        VerifiableCredentialResponseDTO responseDTO = new VerifiableCredentialResponseDTO();
        responseDTO.setCredentialId(credentialId);

        when(walletCredentialsRepository.findByWalletIdOrderByCreatedAtDesc(walletId)).thenReturn(List.of(verifiableCredential));
        when(issuersService.getIssuerConfig(issuerId, credentialType)).thenThrow(new ApiNotAccessibleException("API error"));

        try (MockedStatic<VerifiableCredentialResponseDTO> factoryMock = mockStatic(VerifiableCredentialResponseDTO.class)) {
            factoryMock.when(() -> VerifiableCredentialResponseDTO.fromIssuerConfig(null, locale, credentialId))
                    .thenReturn(responseDTO);

            List<VerifiableCredentialResponseDTO> actualCredentials = walletCredentialService.fetchAllCredentialsForWallet(walletId, base64Key, locale);

            assertEquals(1, actualCredentials.size());
            VerifiableCredentialResponseDTO actual = actualCredentials.getFirst();
            assertEquals(credentialId, actual.getCredentialId());
            assertEquals(List.of(), actual.getStatusChecks());
            assertEquals(verifiableCredential.getStatusLastCheckedAt(), actual.getLastCheckedAt());
            assertEquals(verifiableCredential.getExpired(), actual.getIsExpired());
            verify(walletCredentialsRepository).findByWalletIdOrderByCreatedAtDesc(walletId);
            verify(issuersService).getIssuerConfig(issuerId, credentialType);
            factoryMock.verify(() -> VerifiableCredentialResponseDTO.fromIssuerConfig(null, locale, credentialId));
        }
    }

    @Test
    public void should_storeRefreshedStatus_when_checkSucceeds() throws Exception {
        VCCredentialResponse vcResponse = VCCredentialResponse.builder().format("mso_mdoc").credential("mdoc").build();
        List<CredentialStatusCheck> statusChecks = List.of(new CredentialStatusCheck("revocation", false));
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.of(verifiableCredential));
        when(dataProtectionService.decryptCredential("encryptedCredential", base64Key)).thenReturn("stored-credential");
        when(objectMapper.readValue("stored-credential", VCCredentialResponse.class)).thenReturn(vcResponse);
        when(credentialVerifierService.verify(eq(vcResponse))).thenReturn(new CredentialVerificationResult(statusChecks, false));

        CredentialStatusResponseDTO response = walletCredentialService.checkCredentialStatus(walletId, credentialId, base64Key);

        assertEquals(credentialId, response.getCredentialId());
        assertEquals(statusChecks, response.getStatusChecks());
        assertEquals(statusChecks, verifiableCredential.getStatusChecks());
        assertEquals(response.getLastCheckedAt(), verifiableCredential.getStatusLastCheckedAt());
        assertEquals(Boolean.FALSE, response.getIsExpired());
        assertEquals(Boolean.FALSE, verifiableCredential.getExpired());
        verify(walletCredentialsRepository).save(verifiableCredential);
    }

    @Test
    public void should_returnEmptyStatusChecks_when_storedStatusIsNull() throws Exception {
        VCCredentialResponse vcResponse = VCCredentialResponse.builder().format("mso_mdoc").credential("mdoc").build();
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.of(verifiableCredential));
        when(dataProtectionService.decryptCredential("encryptedCredential", base64Key)).thenReturn("stored-credential");
        when(objectMapper.readValue("stored-credential", VCCredentialResponse.class)).thenReturn(vcResponse);
        when(credentialVerifierService.verify(eq(vcResponse))).thenReturn(new CredentialVerificationResult(List.of(), false));

        CredentialStatusResponseDTO response = walletCredentialService.checkCredentialStatus(walletId, credentialId, base64Key);

        assertEquals(List.of(), response.getStatusChecks());
        assertNull(verifiableCredential.getStatusChecks());
        verify(walletCredentialsRepository).save(verifiableCredential);
    }

    @Test
    public void should_storeExpired_when_verifierReportsVcExpired() throws Exception {
        VCCredentialResponse vcResponse = VCCredentialResponse.builder().format("mso_mdoc").credential("mdoc").build();
        List<CredentialStatusCheck> statusChecks = List.of(new CredentialStatusCheck("revocation", true));
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.of(verifiableCredential));
        when(dataProtectionService.decryptCredential("encryptedCredential", base64Key)).thenReturn("stored-credential");
        when(objectMapper.readValue("stored-credential", VCCredentialResponse.class)).thenReturn(vcResponse);
        when(credentialVerifierService.verify(eq(vcResponse))).thenReturn(new CredentialVerificationResult(statusChecks, true));

        CredentialStatusResponseDTO response = walletCredentialService.checkCredentialStatus(walletId, credentialId, base64Key);

        assertEquals(Boolean.TRUE, response.getIsExpired());
        assertEquals(Boolean.TRUE, verifiableCredential.getExpired());
        verify(walletCredentialsRepository).save(verifiableCredential);
    }

    @Test
    public void should_leaveStoredStatusUnchanged_when_statusCheckFails() throws Exception {
        VCCredentialResponse vcResponse = VCCredentialResponse.builder().format("mso_mdoc").credential("mdoc").build();
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.of(verifiableCredential));
        when(dataProtectionService.decryptCredential("encryptedCredential", base64Key)).thenReturn("stored-credential");
        when(objectMapper.readValue("stored-credential", VCCredentialResponse.class)).thenReturn(vcResponse);
        when(credentialVerifierService.verify(eq(vcResponse))).thenThrow(new CredentialStatusException(CREDENTIAL_STATUS_UNAVAILABLE));

        assertThrows(CredentialStatusException.class,
                () -> walletCredentialService.checkCredentialStatus(walletId, credentialId, base64Key));

        verify(walletCredentialsRepository, never()).save(any());
    }

    @Test
    public void shouldFetchVerifiableCredentialSuccessfully() throws Exception {
        // Mocked VC JSON as String
        VCCredentialResponse vcResponse = VCCredentialResponse.builder()
                .format("ldp_vc")
                .credential(VCCredentialProperties.builder()
                        .type(List.of(credentialType))
                        .issuer("issuer123")
                        .issuanceDate("2024-01-01T00:00:00Z")
                        .credentialSubject(Map.of("name", "John Doe"))
                        .build())
                .build();

        String decryptedCredentialJson = new ObjectMapper().writeValueAsString(vcResponse);

        // Setup repository
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId))
                .thenReturn(Optional.of(verifiableCredential));

        // Setup decryption
        when(dataProtectionService.decryptCredential("encryptedCredential", base64Key))
                .thenReturn(decryptedCredentialJson);
        when(objectMapper.readValue(decryptedCredentialJson, VCCredentialResponse.class))
                .thenReturn(vcResponse);
        // IssuerDTO
        IssuerDTO issuerDTO = new IssuerDTO();
        issuerDTO.setIssuer_id(issuerId);
        when(issuersService.getIssuerDetails(issuerId)).thenReturn(issuerDTO);

        // Credential Definition that matches VC type
        CredentialDefinitionResponseDto credentialDefinition = new CredentialDefinitionResponseDto();
        credentialDefinition.setType(List.of(credentialType));
        credentialDefinition.setCredentialSubject(Map.of()); // safe stub
        credentialDefinition.setContext(List.of("https://www.w3.org/2018/credentials/v1"));

        // Full IssuerConfig
        CredentialsSupportedResponse supportedResponse = new CredentialsSupportedResponse();
        supportedResponse.setCredentialDefinition(credentialDefinition);
        supportedResponse.setProofTypesSupported(Map.of("ldp_vc", new ProofTypesSupported()));
        supportedResponse.setDisplay(List.of());
        supportedResponse.setFormat("ldp_vc");
        supportedResponse.setScope("scope");

        IssuerConfig issuerConfig = new IssuerConfig(issuerDTO, new CredentialIssuerWellKnownResponse(), supportedResponse);

        when(issuersService.getIssuerConfig(issuerId, credentialType)).thenReturn(issuerConfig);

        // Setup PDF stream
        ByteArrayInputStream pdfContent = new ByteArrayInputStream("PDF Content".getBytes());
        when(credentialPDFGeneratorService.generatePdfForVerifiableCredential(
                eq(credentialType),
                any(VCCredentialResponse.class),
                eq(issuerDTO),
                eq(supportedResponse),
                eq(""),
                eq(null),
                eq(locale),
                any(PdfCredentialStatus.class)
        )).thenReturn(pdfContent);

        // Run
        WalletCredentialResponseDTO actualResponse = walletCredentialService.fetchVerifiableCredential(walletId, credentialId, base64Key, locale);

        // Assert
        assertNotNull(actualResponse);
        assertEquals(String.format("%s_credential.pdf", credentialType), actualResponse.getFileName());
        assertNotNull(actualResponse.getFileContentStream());

        verify(walletCredentialsRepository).findByIdAndWalletId(credentialId, walletId);
        verify(dataProtectionService).decryptCredential("encryptedCredential", base64Key);
        verify(issuersService).getIssuerDetails(issuerId);
        verify(issuersService).getIssuerConfig(issuerId, credentialType);
        verify(credentialPDFGeneratorService).generatePdfForVerifiableCredential(
                eq(credentialType),
                any(VCCredentialResponse.class),
                eq(issuerDTO),
                eq(supportedResponse),
                eq(""),
                eq(null),
                eq(locale),
                eq(PdfCredentialStatus.of(
                        verifiableCredential.getStatusChecks(),
                        verifiableCredential.getExpired(),
                        verifiableCredential.getStatusLastCheckedAt() != null))
        );
    }



    @Test
    public void shouldThrowCredentialNotFoundException() {
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.empty());

        CredentialNotFoundException exception = assertThrows(CredentialNotFoundException.class, () ->
                walletCredentialService.fetchVerifiableCredential(walletId, credentialId, base64Key, locale));

        assertEquals(RESOURCE_NOT_FOUND.getErrorCode(), exception.getErrorCode());
        assertEquals(RESOURCE_NOT_FOUND.getErrorCode() +" --> "+RESOURCE_NOT_FOUND.getErrorMessage(), exception.getMessage());
        verify(walletCredentialsRepository).findByIdAndWalletId(credentialId, walletId);
        verifyNoInteractions(dataProtectionService, credentialPDFGeneratorService);
    }

    @Test
    public void shouldThrowCredentialProcessingExceptionOnDecryptionFailure() throws Exception {
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.of(verifiableCredential));
        when(dataProtectionService.decryptCredential("encryptedCredential", base64Key))
                .thenThrow(new DecryptionException("DECRYPTION_ERROR", "Decryption failed"));

        CredentialProcessingException exception = assertThrows(CredentialProcessingException.class, () ->
                walletCredentialService.fetchVerifiableCredential(walletId, credentialId, base64Key, locale));

        assertEquals(CREDENTIAL_FETCH_EXCEPTION.getErrorCode(), exception.getErrorCode());
        verify(walletCredentialsRepository).findByIdAndWalletId(credentialId, walletId);
        verify(dataProtectionService).decryptCredential("encryptedCredential", base64Key);
        verifyNoInteractions(credentialPDFGeneratorService);
    }

    @Test
    public void shouldDeleteCredentialSuccessfully() throws Exception {
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.of(verifiableCredential));

        walletCredentialService.deleteCredential(credentialId, walletId);

        verify(walletCredentialsRepository).findByIdAndWalletId(credentialId, walletId);
        verify(walletCredentialsRepository).deleteById(credentialId);
    }

    @Test
    public void shouldThrowCredentialNotFoundExceptionWhenDeletingNonExistentCredential() {
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.empty());

        CredentialNotFoundException exception = assertThrows(CredentialNotFoundException.class, () ->
                walletCredentialService.deleteCredential(credentialId, walletId));

        assertEquals(RESOURCE_NOT_FOUND.getErrorCode(), exception.getErrorCode());
        assertEquals(RESOURCE_NOT_FOUND.getErrorCode() + " --> " + RESOURCE_NOT_FOUND.getErrorMessage(), exception.getMessage());
        verify(walletCredentialsRepository).findByIdAndWalletId(credentialId, walletId);
        verify(walletCredentialsRepository, never()).deleteById(anyString());
    }

    @Test
    public void shouldThrowCredentialProcessingExceptionOnJsonProcessingError() throws Exception {
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.of(verifiableCredential));
        when(dataProtectionService.decryptCredential("encryptedCredential", base64Key)).thenReturn("bad-json");
        when(objectMapper.readValue("bad-json", VCCredentialResponse.class)).thenThrow(new com.fasterxml.jackson.core.JsonProcessingException("error") {});

        CredentialProcessingException exception = assertThrows(CredentialProcessingException.class, () ->
                walletCredentialService.fetchVerifiableCredential(walletId, credentialId, base64Key, locale));

        assertEquals(CREDENTIAL_FETCH_EXCEPTION.getErrorCode(), exception.getErrorCode());
        verify(walletCredentialsRepository).findByIdAndWalletId(credentialId, walletId);
        verify(dataProtectionService).decryptCredential("encryptedCredential", base64Key);
        verify(objectMapper).readValue("bad-json", VCCredentialResponse.class);
    }

    @Test
    public void shouldThrowCredentialProcessingExceptionOnNullIssuerConfig() throws Exception {
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.of(verifiableCredential));
        when(dataProtectionService.decryptCredential("encryptedCredential", base64Key)).thenReturn("{}");
        VCCredentialResponse vcResponse = VCCredentialResponse.builder().credential(VCCredentialProperties.builder().type(List.of(credentialType)).build()).build();
        when(objectMapper.readValue(anyString(), eq(VCCredentialResponse.class))).thenReturn(vcResponse);
        when(issuersService.getIssuerDetails(issuerId)).thenReturn(new IssuerDTO());
        when(issuersService.getIssuerConfig(issuerId, credentialType)).thenReturn(null);

        CredentialProcessingException exception = assertThrows(CredentialProcessingException.class, () ->
                walletCredentialService.fetchVerifiableCredential(walletId, credentialId, base64Key, locale));

        assertEquals(CREDENTIAL_FETCH_EXCEPTION.getErrorCode(), exception.getErrorCode());
    }

    @Test
    public void shouldThrowCredentialProcessingExceptionOnCredentialTypeMismatch() throws Exception {
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.of(verifiableCredential));
        when(dataProtectionService.decryptCredential("encryptedCredential", base64Key)).thenReturn("{}");
        VCCredentialResponse vcResponse = VCCredentialResponse.builder().credential(VCCredentialProperties.builder().type(List.of("OtherType")).build()).build();
        when(objectMapper.readValue(anyString(), eq(VCCredentialResponse.class))).thenReturn(vcResponse);
        when(issuersService.getIssuerDetails(issuerId)).thenReturn(new IssuerDTO());

        CredentialDefinitionResponseDto credentialDefinition = new CredentialDefinitionResponseDto();
        credentialDefinition.setType(List.of(credentialType));
        CredentialsSupportedResponse supportedResponse = new CredentialsSupportedResponse();
        supportedResponse.setCredentialDefinition(credentialDefinition);

        IssuerConfig localIssuerConfig = new IssuerConfig(new IssuerDTO(), new CredentialIssuerWellKnownResponse(), supportedResponse);
        when(issuersService.getIssuerConfig(issuerId, credentialType)).thenReturn(localIssuerConfig);

        CredentialProcessingException exception = assertThrows(CredentialProcessingException.class, () ->
                walletCredentialService.fetchVerifiableCredential(walletId, credentialId, base64Key, locale));

        assertEquals(CREDENTIAL_FETCH_EXCEPTION.getErrorCode(), exception.getErrorCode());
    }

    @Test
    public void shouldThrowCredentialProcessingExceptionOnIssuerServiceException() throws Exception {
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.of(verifiableCredential));
        when(dataProtectionService.decryptCredential("encryptedCredential", base64Key)).thenReturn("{}");
        VCCredentialResponse vcResponse = VCCredentialResponse.builder().credential(VCCredentialProperties.builder().type(List.of(credentialType)).build()).build();
        when(objectMapper.readValue(anyString(), eq(VCCredentialResponse.class))).thenReturn(vcResponse);
        when(issuersService.getIssuerDetails(issuerId)).thenThrow(new ApiNotAccessibleException("API error"));

        CredentialProcessingException exception = assertThrows(CredentialProcessingException.class, () ->
                walletCredentialService.fetchVerifiableCredential(walletId, credentialId, base64Key, locale));

        assertEquals(CREDENTIAL_FETCH_EXCEPTION.getErrorCode(), exception.getErrorCode());
    }

    @Test
    public void shouldThrowCredentialProcessingExceptionOnPdfGenerationException() throws Exception {
        when(walletCredentialsRepository.findByIdAndWalletId(credentialId, walletId)).thenReturn(Optional.of(verifiableCredential));
        when(dataProtectionService.decryptCredential("encryptedCredential", base64Key)).thenReturn("{}");
        VCCredentialResponse vcResponse = VCCredentialResponse.builder().credential(VCCredentialProperties.builder().type(List.of(credentialType)).build()).build();
        when(objectMapper.readValue(anyString(), eq(VCCredentialResponse.class))).thenReturn(vcResponse);
        when(issuersService.getIssuerDetails(issuerId)).thenReturn(new IssuerDTO());

        CredentialDefinitionResponseDto credentialDefinition = new CredentialDefinitionResponseDto();
        credentialDefinition.setType(List.of(credentialType));
        CredentialsSupportedResponse supportedResponse = new CredentialsSupportedResponse();
        supportedResponse.setCredentialDefinition(credentialDefinition);

        IssuerConfig localIssuerConfig = new IssuerConfig(new IssuerDTO(), new CredentialIssuerWellKnownResponse(), supportedResponse);
        when(issuersService.getIssuerConfig(issuerId, credentialType)).thenReturn(localIssuerConfig);

        when(credentialPDFGeneratorService.generatePdfForVerifiableCredential(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenThrow(new RuntimeException("PDF error"));

        CredentialProcessingException exception = assertThrows(CredentialProcessingException.class, () ->
                walletCredentialService.fetchVerifiableCredential(walletId, credentialId, base64Key, locale));

        assertEquals(CREDENTIAL_FETCH_EXCEPTION.getErrorCode(), exception.getErrorCode());
    }

    @Test
    public void shouldGetDecryptedCredentialsSuccessfully() throws Exception {
        List<VerifiableCredential> walletCredentials = List.of(testCredential1, testCredential2);

        when(walletCredentialsRepository.findByWalletIdOrderByCreatedAtDesc(walletId))
                .thenReturn(walletCredentials);

        when(dataProtectionService.decryptCredential("encryptedcred1", base64Key))
                .thenReturn(new ObjectMapper().writeValueAsString(testVcResponse1));
        when(dataProtectionService.decryptCredential("encryptedcred2", base64Key))
                .thenReturn(new ObjectMapper().writeValueAsString(testVcResponse2));
        when(objectMapper.readValue(anyString(), eq(VCCredentialResponse.class)))
                .thenReturn(testVcResponse1, testVcResponse2);

        List<DecryptedCredentialDTO> result = walletCredentialService.getDecryptedCredentials(walletId, base64Key);

        assertEquals(2, result.size());
        assertEquals("cred1", result.get(0).getId());
        assertEquals("cred2", result.get(1).getId());
        assertEquals(testVcResponse1, result.get(0).getCredential());
        assertEquals(testVcResponse2, result.get(1).getCredential());

        verify(walletCredentialsRepository).findByWalletIdOrderByCreatedAtDesc(walletId);
        verify(dataProtectionService).decryptCredential("encryptedcred1", base64Key);
        verify(dataProtectionService).decryptCredential("encryptedcred2", base64Key);
        verify(objectMapper, times(2)).readValue(anyString(), eq(VCCredentialResponse.class));
    }

    @Test
    public void shouldGetDecryptedCredentialsWithPartialFailures() throws Exception {
        List<VerifiableCredential> walletCredentials = List.of(testCredential1, testCredential2);

        when(walletCredentialsRepository.findByWalletIdOrderByCreatedAtDesc(walletId))
                .thenReturn(walletCredentials);

        when(dataProtectionService.decryptCredential("encryptedcred1", base64Key))
                .thenReturn(new ObjectMapper().writeValueAsString(testVcResponse1));
        when(dataProtectionService.decryptCredential("encryptedcred2", base64Key))
                .thenThrow(new DecryptionException("DECRYPTION_ERROR", "Decryption failed"));
        when(objectMapper.readValue(anyString(), eq(VCCredentialResponse.class)))
                .thenReturn(testVcResponse1);

        List<DecryptedCredentialDTO> result = walletCredentialService.getDecryptedCredentials(walletId, base64Key);

        assertEquals(1, result.size());
        assertEquals("cred1", result.get(0).getId());
        assertEquals(testVcResponse1, result.get(0).getCredential());

        verify(walletCredentialsRepository).findByWalletIdOrderByCreatedAtDesc(walletId);
        verify(dataProtectionService).decryptCredential("encryptedcred1", base64Key);
        verify(dataProtectionService).decryptCredential("encryptedcred2", base64Key);
        verify(objectMapper).readValue(anyString(), eq(VCCredentialResponse.class));
    }

    @Test
    public void shouldGetDecryptedCredentialsWithJsonParsingFailure() throws Exception {
        List<VerifiableCredential> walletCredentials = List.of(testCredential1, testCredential2);
        String validJson = new ObjectMapper().writeValueAsString(testVcResponse2);

        when(walletCredentialsRepository.findByWalletIdOrderByCreatedAtDesc(walletId))
                .thenReturn(walletCredentials);

        when(dataProtectionService.decryptCredential("encryptedcred1", base64Key))
                .thenReturn("invalid-json");
        when(dataProtectionService.decryptCredential("encryptedcred2", base64Key))
                .thenReturn(validJson);
        
        when(objectMapper.readValue("invalid-json", VCCredentialResponse.class))
                .thenThrow(new com.fasterxml.jackson.core.JsonProcessingException("Invalid JSON") {});
        when(objectMapper.readValue(validJson, VCCredentialResponse.class))
                .thenReturn(testVcResponse2);

        List<DecryptedCredentialDTO> result = walletCredentialService.getDecryptedCredentials(walletId, base64Key);

        assertEquals(1, result.size());
        assertEquals("cred2", result.get(0).getId());
        assertEquals(testVcResponse2, result.get(0).getCredential());

        verify(walletCredentialsRepository).findByWalletIdOrderByCreatedAtDesc(walletId);
        verify(dataProtectionService).decryptCredential("encryptedcred1", base64Key);
        verify(dataProtectionService).decryptCredential("encryptedcred2", base64Key);
        verify(objectMapper).readValue("invalid-json", VCCredentialResponse.class);
        verify(objectMapper).readValue(validJson, VCCredentialResponse.class);
    }

    @Test
    public void shouldGetDecryptedCredentialsWithEmptyWallet() {
        when(walletCredentialsRepository.findByWalletIdOrderByCreatedAtDesc(walletId))
                .thenReturn(List.of());

        List<DecryptedCredentialDTO> result = walletCredentialService.getDecryptedCredentials(walletId, base64Key);

        assertTrue(result.isEmpty());

        verify(walletCredentialsRepository).findByWalletIdOrderByCreatedAtDesc(walletId);
        verifyNoInteractions(dataProtectionService);
        verifyNoInteractions(objectMapper);
    }

    @Test
    public void shouldGetDecryptedCredentialsWithAllFailures() throws Exception {
        List<VerifiableCredential> walletCredentials = List.of(testCredential1, testCredential2);

        when(walletCredentialsRepository.findByWalletIdOrderByCreatedAtDesc(walletId))
                .thenReturn(walletCredentials);

        when(dataProtectionService.decryptCredential("encryptedcred1", base64Key))
                .thenThrow(new DecryptionException("DECRYPTION_ERROR", "Decryption failed"));
        when(dataProtectionService.decryptCredential("encryptedcred2", base64Key))
                .thenThrow(new DecryptionException("DECRYPTION_ERROR", "Decryption failed"));

        List<DecryptedCredentialDTO> result = walletCredentialService.getDecryptedCredentials(walletId, base64Key);

        assertTrue(result.isEmpty());

        verify(walletCredentialsRepository).findByWalletIdOrderByCreatedAtDesc(walletId);
        verify(dataProtectionService).decryptCredential("encryptedcred1", base64Key);
        verify(dataProtectionService).decryptCredential("encryptedcred2", base64Key);
        verifyNoInteractions(objectMapper);
    }

    @Test
    public void shouldDecryptAndParseCredentialSuccessfully() throws Exception {
        String decryptedJson = new ObjectMapper().writeValueAsString(testVcResponse1);

        when(dataProtectionService.decryptCredential("encryptedcred1", base64Key))
                .thenReturn(decryptedJson);
        when(objectMapper.readValue(decryptedJson, VCCredentialResponse.class))
                .thenReturn(testVcResponse1);

        VCCredentialResponse result = ReflectionTestUtils.invokeMethod(
                walletCredentialService, "decryptAndParseCredential", testCredential1, base64Key);

        assertEquals(testVcResponse1, result);
        verify(dataProtectionService).decryptCredential("encryptedcred1", base64Key);
        verify(objectMapper).readValue(decryptedJson, VCCredentialResponse.class);
    }

    @Test
    public void shouldThrowIllegalArgumentExceptionWhenCredentialIsNull() throws Exception {
        java.lang.IllegalArgumentException exception = assertThrows(java.lang.IllegalArgumentException.class, () ->
                ReflectionTestUtils.invokeMethod(walletCredentialService, "decryptAndParseCredential", null, base64Key));

        assertEquals("Credential cannot be null", exception.getMessage());
        verifyNoInteractions(dataProtectionService);
        verifyNoInteractions(objectMapper);
    }

    @Test
    public void shouldThrowIllegalArgumentExceptionWhenCredentialDataIsNull() throws Exception {
        VerifiableCredential credentialWithNullData = createTestCredential("cred1", "issuer1", "type1");
        credentialWithNullData.setCredential(null);

        java.lang.IllegalArgumentException exception = assertThrows(java.lang.IllegalArgumentException.class, () ->
                ReflectionTestUtils.invokeMethod(walletCredentialService, "decryptAndParseCredential", credentialWithNullData, base64Key));

        assertEquals("Credential data cannot be null", exception.getMessage());
        verifyNoInteractions(dataProtectionService);
        verifyNoInteractions(objectMapper);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    public void should_throwIllegalArgumentException_when_decryptedDataIsBlankOrNull(String decryptedValue) throws Exception {
        when(dataProtectionService.decryptCredential("encryptedcred1", base64Key))
                .thenReturn(decryptedValue);

        java.lang.IllegalArgumentException exception = assertThrows(java.lang.IllegalArgumentException.class, () ->
                ReflectionTestUtils.invokeMethod(walletCredentialService, "decryptAndParseCredential", testCredential1, base64Key));

        assertEquals("Failed to decrypt credential or decrypted data is empty", exception.getMessage());
        verify(dataProtectionService).decryptCredential("encryptedcred1", base64Key);
        verifyNoInteractions(objectMapper);
    }

    @Test
    public void shouldThrowDecryptionExceptionWhenDecryptionFails() throws Exception {
        when(dataProtectionService.decryptCredential("encryptedcred1", base64Key))
                .thenThrow(new DecryptionException("DECRYPTION_ERROR", "Decryption failed"));

        Exception thrownException = assertThrows(Exception.class, () ->
                ReflectionTestUtils.invokeMethod(walletCredentialService, "decryptAndParseCredential", testCredential1, base64Key));

        DecryptionException exception = null;
        if (thrownException instanceof java.lang.reflect.UndeclaredThrowableException) {
            Throwable cause = thrownException.getCause();
            assertTrue(cause instanceof DecryptionException,
                    "Expected DecryptionException but got: " + cause.getClass().getName());
            exception = (DecryptionException) cause;
        } else if (thrownException instanceof DecryptionException) {
            exception = (DecryptionException) thrownException;
        } else {
            fail("Expected DecryptionException but got: " + thrownException.getClass().getName());
        }

        assertNotNull(exception, "Exception should not be null");
        assertEquals("DECRYPTION_ERROR", exception.getErrorCode());
        assertEquals("DECRYPTION_ERROR --> Decryption failed", exception.getMessage());
        verify(dataProtectionService).decryptCredential("encryptedcred1", base64Key);
        verifyNoInteractions(objectMapper);
    }

    @Test
    public void shouldThrowIOExceptionWhenJsonParsingFails() throws Exception {
        String invalidJson = "invalid-json";

        when(dataProtectionService.decryptCredential("encryptedcred1", base64Key))
                .thenReturn(invalidJson);
        when(objectMapper.readValue(invalidJson, VCCredentialResponse.class))
                .thenThrow(new com.fasterxml.jackson.core.JsonProcessingException("Invalid JSON") {});

        Exception thrownException = assertThrows(Exception.class, () ->
                ReflectionTestUtils.invokeMethod(walletCredentialService, "decryptAndParseCredential", testCredential1, base64Key));

        IOException exception = null;
        if (thrownException instanceof java.lang.reflect.UndeclaredThrowableException) {
            Throwable cause = thrownException.getCause();
            assertTrue(cause instanceof IOException,
                    "Expected IOException but got: " + cause.getClass().getName());
            exception = (IOException) cause;
        } else if (thrownException instanceof IOException) {
            exception = (IOException) thrownException;
        } else {
            fail("Expected IOException but got: " + thrownException.getClass().getName());
        }

        assertNotNull(exception, "Exception should not be null");
        assertEquals("Invalid JSON", exception.getMessage());
        verify(dataProtectionService).decryptCredential("encryptedcred1", base64Key);
        verify(objectMapper).readValue(invalidJson, VCCredentialResponse.class);
    }

    private VerifiableCredential createTestCredential(String id, String issuerId, String credentialType) {
        VerifiableCredential credential = new VerifiableCredential();
        credential.setId(id);
        credential.setWalletId(walletId);
        credential.setCredential("encrypted" + id);
        credential.setCreatedAt(Instant.now());
        credential.setUpdatedAt(Instant.now());

        CredentialMetadata metadata = new CredentialMetadata();
        metadata.setIssuerId(issuerId);
        metadata.setCredentialType(credentialType);
        credential.setCredentialMetadata(metadata);

        return credential;
    }

    private VCCredentialResponse createTestVCCredentialResponse(String credentialType) {
        return VCCredentialResponse.builder()
                .format("ldp_vc")
                .credential(VCCredentialProperties.builder()
                        .type(List.of(credentialType))
                        .issuer("issuer123")
                        .issuanceDate("2024-01-01T00:00:00Z")
                        .credentialSubject(Map.of("name", "John Doe"))
                        .build())
                .build();
    }
}