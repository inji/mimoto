package io.mosip.mimoto.service;

import io.mosip.mimoto.constant.BindingMethod;
import io.mosip.mimoto.constant.SigningAlgorithm;
import io.mosip.mimoto.dto.IssuerDTO;
import io.mosip.mimoto.dto.mimoto.*;
import io.mosip.mimoto.util.BindingMethodUtil;
import io.mosip.mimoto.util.Draft13CredentialRequestBuilder;
import io.mosip.mimoto.util.SigningKeyUtil;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.nimbusds.jose.JOSEException;
import io.mosip.mimoto.exception.DecryptionException;
import io.mosip.mimoto.exception.InvalidRequestException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.*;
import java.util.stream.Collectors;

import static io.mosip.mimoto.exception.ErrorConstants.INVALID_REQUEST;
import static io.mosip.mimoto.util.IssuerConfigUtil.requiresProof;

@Service
@Slf4j
public class Draft13CredentialRequestService {

    @Value("${signing.algorithms.priority.order:ED25519,ES256K,ES256,RS256}")
    private String signingAlgorithmsPriorityOrder;

    private static final SigningAlgorithm FALLBACK_SIGNING_ALG = SigningAlgorithm.ED25519;

    private final Draft13CredentialRequestBuilder draft13CredentialRequestBuilder;

    private final KeyPairRetrievalService keyPairService;

    private final BindingMethodUtil bindingMethodUtil;

    public Draft13CredentialRequestService(Draft13CredentialRequestBuilder draft13CredentialRequestBuilder, KeyPairRetrievalService keyPairService, BindingMethodUtil bindingMethodUtil) {
        this.draft13CredentialRequestBuilder = draft13CredentialRequestBuilder;
        this.keyPairService = keyPairService;
        this.bindingMethodUtil = bindingMethodUtil;
    }

    public Set<String> getSigningAlgorithmsPriorityOrder() {
        return Arrays.stream(signingAlgorithmsPriorityOrder.split(","))
                .map(String::trim).collect(Collectors.toCollection(LinkedHashSet::new));
    }

    public Draft13VCCredentialRequest buildRequest(IssuerDTO issuerDTO,
                                            String credentialConfigurationId,
                                            CredentialIssuerWellKnownResponse wellKnownResponse,
                                            String cNonce,
                                            String walletId,
                                            String base64EncodedWalletKey,
                                            boolean isLoginFlow) throws GeneralSecurityException, JOSEException, DecryptionException {
        CredentialsSupportedResponse credentialsSupportedResponse = wellKnownResponse.getCredentialConfigurationsSupported() == null
                ? null : wellKnownResponse.getCredentialConfigurationsSupported().get(credentialConfigurationId);

        if (credentialsSupportedResponse == null) {
            throw new InvalidRequestException(INVALID_REQUEST.getErrorCode(), "Unsupported credential_configuration_id: " + credentialConfigurationId);
        }

        if (requiresProof(credentialsSupportedResponse)) {
            return buildRequestWithProof(issuerDTO, credentialsSupportedResponse, wellKnownResponse, cNonce, walletId, base64EncodedWalletKey, isLoginFlow);
        }

        log.debug("Issuer does not require a proof, building request without proof");
        return draft13CredentialRequestBuilder.buildCredentialRequest(credentialsSupportedResponse.getFormat(), null, credentialsSupportedResponse);
    }

    private Draft13VCCredentialRequest buildRequestWithProof(IssuerDTO issuerDTO,
                                                             CredentialsSupportedResponse credentialsSupportedResponse,
                                                             CredentialIssuerWellKnownResponse wellKnownResponse,
                                                             String cNonce,
                                                             String walletId,
                                                             String base64EncodedWalletKey,
                                                             boolean isLoginFlow) throws GeneralSecurityException, JOSEException, DecryptionException {
        SigningAlgorithm signingAlgorithm = resolveAlgorithm(credentialsSupportedResponse);
        BindingMethod bindingMethod = bindingMethodUtil.selectBindingMethod(credentialsSupportedResponse.getCryptographicBindingMethodsSupported());

        String jwt;
        if (isLoginFlow) {
            jwt = generateJwtUsingDBKeys(walletId, base64EncodedWalletKey, signingAlgorithm, wellKnownResponse, issuerDTO, cNonce, bindingMethod);
        } else {
            KeyPair keyPair = SigningKeyUtil.generateKeyPair(signingAlgorithm);
            log.debug("Generated KeyPair for signing signingAlgorithm: {}", signingAlgorithm);
            jwt = SigningKeyUtil.generateJwt(signingAlgorithm, wellKnownResponse.getCredentialIssuer(), issuerDTO.getClient_id(), cNonce, keyPair, bindingMethod);
        }

        String format = credentialsSupportedResponse.getFormat();
        return credentialsSupportedResponse.getProofTypesSupported()
                .keySet()
                .stream()
                .findFirst()
                .map(proofType -> {
                    VCCredentialRequestProof proof = VCCredentialRequestProof.builder()
                            .proofType(proofType)
                            .jwt(jwt)
                            .build();
                    return draft13CredentialRequestBuilder.buildCredentialRequest(format, proof, credentialsSupportedResponse);
                })
                .orElseThrow(() -> new IllegalArgumentException("No proof type available"));
    }

    private SigningAlgorithm resolveAlgorithm(CredentialsSupportedResponse credentialsSupportedResponse) {
        Map<String, ProofTypesSupported> proofTypesSupported = credentialsSupportedResponse.getProofTypesSupported();
        ProofTypesSupported proofSigningAlgValuesSupported = proofTypesSupported.get("jwt");
        Set<String> signingAlgoPriorityOrderSet = getSigningAlgorithmsPriorityOrder();


        return Optional
                .ofNullable(proofSigningAlgValuesSupported)
                .map(ProofTypesSupported::getProofSigningAlgValuesSupported)
                .flatMap(issuerSupportedAlgorithms -> signingAlgoPriorityOrderSet.stream()
                        .filter(priorityAlgorithm -> issuerSupportedAlgorithms.stream().
                                anyMatch(issuerSupportedAlgorithm -> issuerSupportedAlgorithm.equalsIgnoreCase(priorityAlgorithm)))
                        .findFirst())
                .map(SigningAlgorithm::fromString)
                .orElseGet(() -> {
                    if (proofSigningAlgValuesSupported == null) {
                        log.warn("JWT proof type is missing in proof_types_supported field of Issuer well-known so falling back to {}", FALLBACK_SIGNING_ALG);
                    } else {
                        log.warn("None of the Issuer Supported Algorithms: {} are found in the predefined signing algorithms priority order: {} so falling back to {}",
                                proofSigningAlgValuesSupported.getProofSigningAlgValuesSupported(), signingAlgoPriorityOrderSet, FALLBACK_SIGNING_ALG);
                    }
                    return FALLBACK_SIGNING_ALG;
                });
    }

    private String generateJwtUsingDBKeys(String walletId,
                                          String base64EncodedWalletKey,
                                          SigningAlgorithm signingAlgorithm,
                                          CredentialIssuerWellKnownResponse wellKnownResponse,
                                          IssuerDTO issuerDTO,
                                          String cNonce,
                                          BindingMethod bindingMethod) throws JOSEException, DecryptionException {

        KeyPair keyPair = keyPairService.getKeyPairFromDB(walletId, base64EncodedWalletKey, signingAlgorithm);

        return SigningKeyUtil.generateJwt(signingAlgorithm,
                wellKnownResponse.getCredentialIssuer(),
                issuerDTO.getClient_id(),
                cNonce,
                keyPair,
                bindingMethod);
    }
}
