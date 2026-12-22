package io.mosip.mimoto.service.impl;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.jayway.jsonpath.JsonPath;
import com.jayway.jsonpath.PathNotFoundException;
import io.mosip.mimoto.constant.CredentialFormat;
import io.mosip.mimoto.dto.CredentialDTO;
import io.mosip.mimoto.dto.CredentialSetInfo;
import io.mosip.mimoto.dto.DecryptedCredentialDTO;
import io.mosip.mimoto.dto.DcqlQueryGroup;
import io.mosip.mimoto.dto.MatchingCredentialsDTO;
import io.mosip.mimoto.dto.MatchingCredentialsResponseDTO;
import io.mosip.mimoto.dto.mimoto.IssuerConfig;
import io.mosip.mimoto.dto.mimoto.VCCredentialProperties;
import io.mosip.mimoto.dto.mimoto.VCCredentialResponse;
import io.mosip.mimoto.dto.mimoto.VerifiableCredentialResponseDTO;
import io.mosip.mimoto.dto.resident.VerifiablePresentationSessionData;
import io.mosip.mimoto.exception.ApiNotAccessibleException;
import io.mosip.mimoto.exception.InvalidIssuerIdException;
import io.mosip.mimoto.exception.InvalidRequestException;
import io.mosip.mimoto.service.CredentialFormatHandlerFactory;
import io.mosip.mimoto.service.CredentialFormatHandler;
import io.mosip.mimoto.service.CredentialMatchingService;
import io.mosip.mimoto.service.IssuersService;
import io.mosip.mimoto.service.WalletCredentialService;
import io.mosip.mimoto.util.AuthorizationRequestHelper;
import io.mosip.mimoto.util.JwtUtils;
import io.mosip.mimoto.util.DcqlClaimSetHelper;
import io.mosip.mimoto.util.DcqlCredentialSetHelper;
import io.mosip.mimoto.util.DcqlMatchingHelper;
import io.mosip.mimoto.util.MdocSelectiveDisclosureUtil;
import io.mosip.mimoto.util.MdocSelectiveDisclosureUtil.MdocClaim;
import io.mosip.openID4VP.authorizationRequest.presentationDefinition.*;
import io.mosip.openID4VP.dcql.evaluator.MatchingCredential;
import io.mosip.openID4VP.dcql.evaluator.MatchingCredentialsResult;
import io.mosip.openID4VP.dcql.evaluator.QueryMatchResult;
import io.mosip.openID4VP.dcql.query.ClaimsQuery;
import io.mosip.openID4VP.dcql.query.CredentialQuery;
import io.mosip.openID4VP.dcql.query.CredentialSetQuery;
import io.mosip.openID4VP.dcql.query.DCQLQuery;
import io.mosip.openID4VP.helper.DCQLHelper;
import io.mosip.openID4VP.wallet.Credential;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.stereotype.Service;

import static io.mosip.mimoto.exception.ErrorConstants.INVALID_REQUEST;
import static io.mosip.mimoto.exception.ErrorConstants.UNSUPPORTED_FORMAT;

import java.io.IOException;
import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

@Slf4j
@Service
public class CredentialMatchingServiceImpl implements CredentialMatchingService {

    private static final String JSON_PATH_PREFIX = "$.";
    private static final String JSON_PATH_BRACKET_PREFIX = "$[";
    private static final String LDP_VC_FORMAT = "ldp_vc";
    private static final String PROOF_TYPE_KEY = "proof_type";
    private static final String SD_JWT_ALG_VALUES_KEY = "sd-jwt_alg_values";
    private static final String CREDENTIAL_SUBJECT_PREFIX = "credentialSubject.";
    private static final String ALG = "alg";
    private static final String CREDENTIAL_SUBJECT = "credentialSubject";
    private static final String SD = "_sd";
    private static final String PUBLIC_CLAIMS = "publicClaims";
    private static final String SD_CLAIMS = "sdClaims";
    private static final String SD_CLAIM_VALUES = "sdClaimValues";

    private final ObjectMapper objectMapper;

    private final IssuersService issuersService;

    private final OpenID4VPService openID4VPService;

    private final WalletCredentialService walletCredentialService;

    private final CredentialFormatHandlerFactory credentialFormatHandlerFactory;

    private final DCQLHelper dcqlHelper = new DCQLHelper();

    public CredentialMatchingServiceImpl(ObjectMapper objectMapper, IssuersService issuersService, OpenID4VPService openID4VPService, WalletCredentialService walletCredentialService, CredentialFormatHandlerFactory credentialFormatHandlerFactory) {
        this.objectMapper = objectMapper;
        this.issuersService = issuersService;
        this.openID4VPService = openID4VPService;
        this.walletCredentialService = walletCredentialService;
        this.credentialFormatHandlerFactory = credentialFormatHandlerFactory;
    }


    @Override
    public MatchingCredentialsDTO getMatchingCredentials(VerifiablePresentationSessionData sessionData, String walletId, String base64Key) throws ApiNotAccessibleException, IOException {
        validateMatchingCredentialsRequest(sessionData, walletId);

        List<DecryptedCredentialDTO> decryptedCredentials = walletCredentialService.getDecryptedCredentials(walletId, base64Key);

        if (sessionData.isDcql()) {
            log.info("matchWithDcqlQuery: walletId={}", walletId);
            return matchWithDcqlQuery(sessionData, decryptedCredentials);
        }
        log.info("matchWithPresentationDefinition: walletId={}", walletId);
        return matchWithPresentationDefinition(sessionData, base64Key, decryptedCredentials);
    }

    private void validateMatchingCredentialsRequest(VerifiablePresentationSessionData sessionData, String walletId) {
        if (sessionData == null
                || StringUtils.isBlank(sessionData.getPresentationId())
                || StringUtils.isBlank(sessionData.getAuthorizationRequest())) {
            throw new IllegalArgumentException("Session data cannot be null or empty");
        }
        if (StringUtils.isBlank(walletId)) {
            throw new IllegalArgumentException("Wallet ID cannot be null or empty");
        }
    }

    private MatchingCredentialsDTO matchWithPresentationDefinition(
            VerifiablePresentationSessionData sessionData,
            String base64Key,
            List<DecryptedCredentialDTO> decryptedCredentials) throws ApiNotAccessibleException, IOException {

        // Extract presentation definition from the session data
        PresentationDefinition presentationDefinition = openID4VPService.resolvePresentationDefinition(sessionData.getPresentationId(), sessionData.getAuthorizationRequest(), sessionData.isVerifierClientPreregistered());

        validateInputParameters(presentationDefinition, base64Key);

        if (decryptedCredentials.isEmpty()) {
            MatchingCredentialsResponseDTO emptyResponse = createEmptyResponseWithMissingClaims(presentationDefinition);
            return MatchingCredentialsDTO.builder()
                    .matchingCredentialsResponse(emptyResponse)
                    .matchingCredentials(new ArrayList<>())
                    .build();
        }

        List<InputDescriptor> descriptors = presentationDefinition.getInputDescriptors();
        Map<Integer, List<CredentialDTO>> matchingCredentialsByDescriptor = new HashMap<>();
        Map<String, String> credentialToInputDescriptor = new HashMap<>();
        Set<String> missingClaims = new HashSet<>();

        IntStream.range(0, descriptors.size())
                .forEach(i -> {
                    InputDescriptor descriptor = descriptors.get(i);
                    List<DecryptedCredentialDTO> descriptorMatches = decryptedCredentials.stream()
                            .filter(decrypted -> matchesInputDescriptor(decrypted.getCredential(), descriptor))
                            .toList();

                    List<CredentialDTO> matches = descriptorMatches.stream()
                            .map(match -> buildAvailableCredential(match, descriptor))
                            .toList();

                    if (!matches.isEmpty()) {
                        descriptorMatches.forEach(dto -> credentialToInputDescriptor.put(dto.getId(), descriptor.getId()));
                        matchingCredentialsByDescriptor.put(i, matches);
                    } else {
                        boolean hasFormatMatch = decryptedCredentials.stream()
                                .anyMatch(decrypted -> matchesFormat(decrypted.getCredential(), descriptor.getFormat()));
                        if (hasFormatMatch) {
                            missingClaims.addAll(extractClaimsFromInputDescriptor(descriptor));
                        } else {
                            missingClaims.addAll(extractFormatConstraintKeys(descriptor));
                        }
                    }
                });

        // Flatten all matching credentials into a single list, removing duplicates by credential ID
        Set<String> addedCredentialIds = new HashSet<>();
        List<CredentialDTO> availableCredentials = matchingCredentialsByDescriptor.values().stream()
                .flatMap(List::stream)
                .filter(credential -> addedCredentialIds.add(credential.getCredentialId()))
                .toList();

        MatchingCredentialsResponseDTO matchingCredentialsResponse = MatchingCredentialsResponseDTO.builder()
                .availableCredentials(availableCredentials)
                .missingClaims(missingClaims)
                .build();

        Set<String> matchedCredentialIds = availableCredentials.stream()
                .map(CredentialDTO::getCredentialId)
                .collect(Collectors.toSet());

        List<DecryptedCredentialDTO> matchingCredentials = decryptedCredentials.stream()
                .filter(credential -> matchedCredentialIds.contains(credential.getId()))
                .peek(credential -> credential.setIdentifier(credentialToInputDescriptor.get(credential.getId())))
                .toList();

        return MatchingCredentialsDTO.builder()
                .matchingCredentialsResponse(matchingCredentialsResponse)
                .matchingCredentials(matchingCredentials)
                .build();
    }

    private MatchingCredentialsDTO matchWithDcqlQuery(
            VerifiablePresentationSessionData sessionData,
            List<DecryptedCredentialDTO> decryptedCredentials) throws ApiNotAccessibleException, IOException {

        DCQLQuery dcqlQuery = AuthorizationRequestHelper.extractDcqlQuery(sessionData.getParsedAuthorizationRequest());

        if (dcqlQuery == null) {
            throw new InvalidRequestException(INVALID_REQUEST.getErrorCode(),
                    "Authorization request does not contain a DCQL query");
        }

        Map<String, DecryptedCredentialDTO> credentialsById = decryptedCredentials.stream()
                .collect(Collectors.toMap(DecryptedCredentialDTO::getId, dto -> dto, (a, b) -> a, LinkedHashMap::new));

        DCQLQuery normalizedDcqlQuery = DcqlMatchingHelper.normalizeDcqlQuery(dcqlQuery);

        List<Credential> credentialWithCredentialFormat =
                DcqlMatchingHelper.constructCredentialWithCredentialFormat(decryptedCredentials, objectMapper);

        if (credentialWithCredentialFormat.isEmpty() && !decryptedCredentials.isEmpty()) {
            log.warn("matchWithDcqlQuery: no wallet credentials could be mapped for inji-openid4vp evaluation; "
                    + "SD-JWT credentials must be stored as the raw token string");
        }

        MatchingCredentialsResult evaluationResult =
                dcqlHelper.getMatchingCredentials(credentialWithCredentialFormat, normalizedDcqlQuery);

        List<DcqlQueryGroup> queryGroups = new ArrayList<>();
        Map<String, DecryptedCredentialDTO> matchedById = new LinkedHashMap<>();

        for (CredentialQuery credentialQuery : normalizedDcqlQuery.getCredentials()) {
            QueryMatchResult queryMatch = evaluationResult.getQueryMatches().get(credentialQuery.getId());
            List<DecryptedCredentialDTO> matches = resolveMatchedCredentials(
                    credentialsById, credentialQuery, queryMatch, matchedById);

            Set<String> missingClaims = matches.isEmpty()
                    ? DcqlMatchingHelper.resolveMissingClaims(credentialQuery, queryMatch)
                    : Collections.emptySet();

            // Index the library's per-credential matched claims so sdClaims reflects only
            // what the library evaluated as matched — not every claim in the query.
            Map<String, List<ClaimsQuery>> matchedClaimsByCredId = buildMatchedClaimsIndex(queryMatch);

            List<CredentialDTO> credentialDTOs = matches.stream()
                    .map(match -> buildAvailableCredential(
                            match,
                            matchedClaimsByCredId.getOrDefault(match.getId(), Collections.emptyList())))
                    .toList();

            queryGroups.add(DcqlQueryGroup.builder()
                    .queryId(credentialQuery.getId())
                    .multiple(credentialQuery.getMultiple())
                    .availableCredentials(credentialDTOs)
                    .missingClaims(missingClaims)
                    .build());
        }

        List<CredentialSetInfo> credentialSets = DcqlCredentialSetHelper.resolveEffectiveCredentialSets(dcqlQuery)
                .stream()
                .map(this::toCredentialSetInfo)
                .toList();

        log.info("matchWithDcqlQuery: queries={}, credentialSets={}, totalMatched={}, dcqlSuccess={}",
                queryGroups.size(), credentialSets.size(), matchedById.size(), evaluationResult.getSuccess());

        MatchingCredentialsResponseDTO matchingCredentialsResponse = MatchingCredentialsResponseDTO.builder()
                .queryGroups(queryGroups)
                .credentialSets(credentialSets)
                .build();

        return MatchingCredentialsDTO.builder()
                .matchingCredentialsResponse(matchingCredentialsResponse)
                .matchingCredentials(new ArrayList<>(matchedById.values()))
                .build();
    }

    private List<DecryptedCredentialDTO> resolveMatchedCredentials(
            Map<String, DecryptedCredentialDTO> credentialsById,
            CredentialQuery credentialQuery,
            QueryMatchResult queryMatch,
            Map<String, DecryptedCredentialDTO> matchedById) {
        if (queryMatch == null || queryMatch.getMatchingCredentials() == null) {
            return List.of();
        }

        List<DecryptedCredentialDTO> matches = new ArrayList<>();
        for (MatchingCredential matchingCredential : queryMatch.getMatchingCredentials()) {
            DecryptedCredentialDTO dto = credentialsById.get(matchingCredential.getCredentialId());
            if (dto == null) {
                continue;
            }
            // Copy before binding query id — the same wallet credential may match multiple
            // CredentialQuerys; mutating the shared instance would overwrite identifier.
            DecryptedCredentialDTO matched = copyWithIdentifier(dto, credentialQuery.getId());
            matchedById.putIfAbsent(matched.getId(), matched);
            matches.add(matched);
        }
        return matches;
    }

    private DecryptedCredentialDTO copyWithIdentifier(DecryptedCredentialDTO source, String identifier) {
        return DecryptedCredentialDTO.builder()
                .id(source.getId())
                .walletId(source.getWalletId())
                .credential(source.getCredential())
                .credentialMetadata(source.getCredentialMetadata())
                .createdAt(source.getCreatedAt())
                .updatedAt(source.getUpdatedAt())
                .identifier(identifier)
                .build();
    }

    private CredentialSetInfo toCredentialSetInfo(CredentialSetQuery credentialSetQuery) {
        return CredentialSetInfo.builder()
                .required(credentialSetQuery.getRequired())
                .options(credentialSetQuery.getOptions())
                .build();
    }

    private void validateInputParameters(PresentationDefinition presentationDefinition, String base64Key) throws IllegalArgumentException {
        if (base64Key == null || base64Key.trim().isEmpty()) {
            throw new IllegalArgumentException("Base64 key cannot be null or empty");
        }

        if (presentationDefinition == null) {
            throw new IllegalArgumentException("Presentation definition cannot be null");
        }

        if (presentationDefinition.getInputDescriptors().isEmpty()) {
            throw new IllegalArgumentException("Presentation definition must contain at least one input descriptor");
        }

        IntStream.range(0, presentationDefinition.getInputDescriptors().size())
                .filter(i -> {
                    InputDescriptor descriptor = presentationDefinition.getInputDescriptors().get(i);
                    return descriptor.getId().trim().isEmpty();
                })
                .findFirst()
                .ifPresent(i -> { throw new IllegalArgumentException("Input descriptor at index " + i + " must have a valid ID"); });
    }

    private MatchingCredentialsResponseDTO createEmptyResponseWithMissingClaims(PresentationDefinition presentationDefinition) {
        log.info("No credentials found for wallet");
        Set<String> missingClaims = presentationDefinition.getInputDescriptors().stream()
                .flatMap(descriptor -> extractFormatConstraintKeys(descriptor).stream())
                .collect(Collectors.toSet());
        return MatchingCredentialsResponseDTO.builder()
                .availableCredentials(Collections.emptyList())
                .missingClaims(missingClaims)
                .build();
    }

    private List<String> extractClaimsFromInputDescriptor(InputDescriptor inputDescriptor) {
        return extractClaimsFromFields(inputDescriptor.getConstraints().getFields(), false);
    }

    /**
     * Common method to extract claims from an array of fields.
     *
     * @param fields      List of Fields objects to extract claims from
     * @param deduplicate Whether to deduplicate claims using LinkedHashSet
     * @return List of extracted claim keys
     */
    private List<String> extractClaimsFromFields(List<Fields> fields, boolean deduplicate) {
        if (fields == null) {
            return Collections.emptyList();
        }

        Stream<String> claimsStream = fields.stream()
                .filter(Objects::nonNull)
                .filter(field -> !field.getPath().isEmpty())
                .flatMap(field -> field.getPath().stream())
                .map(this::extractClaimKeyFromPath)
                .filter(Objects::nonNull)
                .filter(claim -> !claim.isBlank());

        if (deduplicate) {
            return claimsStream.distinct().toList();
        } else {
            return claimsStream.toList();
        }
    }

    private boolean matchesInputDescriptor(VCCredentialResponse vc, InputDescriptor inputDescriptor) {
        Map<String, Map<String, List<String>>> formatToCheck = inputDescriptor.getFormat();

        if (!matchesFormat(vc, formatToCheck)) {
            return false;
        }

        // ISO 18013-7: the input descriptor id of an mdoc request is the requested docType
        if (CredentialFormat.isMdoc(vc.getFormat()) && !matchesMdocDocType(vc, inputDescriptor)) {
            return false;
        }

        if (inputDescriptor.getConstraints().getFields() != null) {
            return matchesConstraints(vc, inputDescriptor.getConstraints());
        }
        return true;
    }

    private boolean matchesFormat(VCCredentialResponse vc, Map<String, Map<String, List<String>>> descriptorFormat) {
        if (descriptorFormat == null) {
            return true;
        }

        String vcFormat = vc.getFormat();

        if (CredentialFormat.isSdJwt(vcFormat) && descriptorFormat.containsKey(vcFormat.toLowerCase())) {
            return matchesSdJwtAlgorithm(vc, descriptorFormat, vcFormat.toLowerCase());
        }
        if (CredentialFormat.LDP_VC.getFormat().equalsIgnoreCase(vcFormat) && descriptorFormat.containsKey(LDP_VC_FORMAT)) {
            return matchesLdpVcFormat(vc, descriptorFormat);
        }
        if (CredentialFormat.MSO_MDOC.getFormat().equalsIgnoreCase(vcFormat)
                && descriptorFormat.containsKey(CredentialFormat.MSO_MDOC.getFormat().toLowerCase())) {
            return true;
        }
        return false;
    }

    private boolean matchesMdocDocType(VCCredentialResponse vc, InputDescriptor inputDescriptor) {
        if (!(vc.getCredential() instanceof String mdoc)) {
            return false;
        }
        String docType = MdocSelectiveDisclosureUtil.docType(mdoc);
        return docType != null && docType.equals(inputDescriptor.getId());
    }

    private boolean matchesLdpVcFormat(VCCredentialResponse vc, Map<String, Map<String, List<String>>> descriptorFormat) {
        Map<String, List<String>> ldpVcFormat = descriptorFormat.get(LDP_VC_FORMAT);

        if (ldpVcFormat == null) {
            return false;
        }

        if (!ldpVcFormat.containsKey(PROOF_TYPE_KEY)) {
            return false;
        }

        VCCredentialProperties ldpCredential = objectMapper.convertValue(vc.getCredential(), VCCredentialProperties.class);
        String vcProofType = ldpCredential.getProof() != null ? ldpCredential.getProof().getType() : null;
        List<String> requiredProofTypes = ldpVcFormat.get(PROOF_TYPE_KEY);

        if (requiredProofTypes == null || requiredProofTypes.isEmpty()) {
            return true;
        }

        return vcProofType != null && requiredProofTypes.contains(vcProofType);
    }

    private boolean matchesSdJwtAlgorithm(VCCredentialResponse vc, Map<String, Map<String, List<String>>> requestFormat, String formatKey) {
        if (vc.getCredential() == null || !(vc.getCredential() instanceof String sdJwtString)) {
            return false;
        }

        Map<String, List<String>> sdJwtFormat = requestFormat.get(formatKey);
        List<?> requestAlgorithms = sdJwtFormat.get(SD_JWT_ALG_VALUES_KEY);
        if (requestAlgorithms != null) {
            return requestAlgorithms.contains(extractSdJwtAlgorithm(sdJwtString));
        }
        return true; // No sd-jwt_alg_values constraint → any algorithm is acceptable
    }

    private String extractSdJwtAlgorithm(String sdJwtString) {
        if (sdJwtString == null || sdJwtString.trim().isEmpty()) {
            return null;
        }
        try {
            Map<String, Object> header = JwtUtils.parseJwtHeader(sdJwtString);
            return (String) header.get(ALG);
        } catch (Exception e) {
            log.warn("Failed to extract algorithm from SD-JWT header", e);
            return null;
        }
    }

    private boolean matchesConstraints(VCCredentialResponse vc, Constraints constraints) {
        if (constraints.getFields() == null) {
            return true;
        }

        return constraints.getFields().stream().allMatch(field -> {
            if (field.getPath().isEmpty()) {
                return true;
            }
            return field.getPath().stream().anyMatch(path -> matchesFieldPath(vc, path, field.getFilter()));
        });
    }

    private boolean matchesFieldPath(VCCredentialResponse vc, String path, Filter filter) {
        Object credentialData = getCredentialData(vc);

        List<Object> matches = evaluateJsonPath(path, credentialData);

        if (matches.isEmpty()) {
            return false;
        }

        return matches.stream().anyMatch(match -> matchesFilter(match, filter));
    }

    private Object getCredentialData(VCCredentialResponse vc) {
        String format = vc.getFormat();
        CredentialFormatHandler credentialFormatHandler = credentialFormatHandlerFactory.getHandler(vc.getFormat());

        if (CredentialFormat.LDP_VC.getFormat().equalsIgnoreCase(format)) {
            return credentialFormatHandler.extractAllCredentialProperties(vc);
        } else if (CredentialFormat.isSdJwt(format)) {
            Map<String, ?> extractedMap = credentialFormatHandler.extractAllCredentialProperties(vc);
            if (extractedMap == null) {
                return Collections.emptyMap();
            }
            Map<String, Object> credentialClaimsMap = new HashMap<>();
            mergeClaimProperties(credentialClaimsMap, extractedMap.get(PUBLIC_CLAIMS));
            Map<String, Object> sdClaimValues = asStringObjectMap(extractedMap.get("sdClaimValues"));
            if (!sdClaimValues.isEmpty()) {
                mergeClaimProperties(credentialClaimsMap, sdClaimValues);
            } else {
                // Fallback for legacy handler responses: existence checks only.
                mergeClaimProperties(credentialClaimsMap, extractedMap.get(SD_CLAIMS));
            }
            return credentialClaimsMap;
        } else if (CredentialFormat.MSO_MDOC.getFormat().equalsIgnoreCase(format)) {
            // Claims grouped by namespace, so Presentation Exchange paths like
            // $['org.iso.18013.5.1']['given_name'] resolve against the credential
            Map<String, ?> extractedMap = credentialFormatHandler.extractAllCredentialProperties(vc);
            Map<String, Object> values = new LinkedHashMap<>(extractedMap == null
                    ? Collections.emptyMap() : asStringObjectMap(extractedMap.get("sdClaimValues")));
            // The docType descriptor field ($.docType) is not a namespace claim, so expose it explicitly
            if (vc.getCredential() instanceof String mdoc) {
                String docType = MdocSelectiveDisclosureUtil.docType(mdoc);
                if (docType != null) {
                    values.put("docType", docType);
                }
            }
            return values;
        } else {
            throw new InvalidRequestException(UNSUPPORTED_FORMAT.getErrorCode(), "Unsupported credential format: " + format);
        }
    }

    private void mergeClaimProperties(Map<String, Object> target, Object section) {
        target.putAll(asStringObjectMap(section));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> asStringObjectMap(Object section) {
        if (!(section instanceof Map<?, ?> rawMap)) {
            return Collections.emptyMap();
        }
        Map<String, Object> properties = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
            if (entry.getKey() instanceof String key) {
                properties.put(key, entry.getValue());
            }
        }
        return properties;
    }

    static boolean matchesFilter(Object match, Filter filter) {
        if (filter == null) {
            return true;
        }

        String matchValue = match.toString();
        return matchValue.contains(filter.getPattern());

    }

    private List<Object> evaluateJsonPath(String path, Object json) {
        if (path == null || path.trim().isEmpty()) {
            return Collections.emptyList();
        }

        if (!path.startsWith(JSON_PATH_PREFIX) && !path.startsWith(JSON_PATH_BRACKET_PREFIX)) {
            return Collections.emptyList();
        }

        if (json == null) {
            return Collections.emptyList();
        }

        try {
            Object result = JsonPath.read(json, path);

            if (result == null) {
                return Collections.emptyList();
            }

            if (result instanceof List) {
                return (List<Object>) result;
            }

            return Collections.singletonList(result);

        } catch (PathNotFoundException e) {
            log.debug("Path not found in JSON: {}", path);
            return Collections.emptyList();
        }
    }

    private String extractClaimKeyFromPath(String path) {
        if (path == null || path.isBlank()) {
            return null;
        }
        int lastDot = path.lastIndexOf('.');
        String tail = lastDot >= 0 ? path.substring(lastDot + 1) : path;
        if (tail.startsWith("$")) {
            tail = tail.substring(1);
        }
        return tail;
    }

    private CredentialDTO buildAvailableCredential(DecryptedCredentialDTO decryptedCredentialDTO, InputDescriptor descriptor) {
        String issuerId = decryptedCredentialDTO.getCredentialMetadata().getIssuerId();
        String credentialType = decryptedCredentialDTO.getCredentialMetadata().getCredentialType();

        String credentialTypeDisplayName = "Unknown Credential";
        String credentialTypeLogo = null;
        try {
            IssuerConfig issuerConfig = issuersService.getIssuerConfig(issuerId, credentialType);
            if (issuerConfig != null) {
                VerifiableCredentialResponseDTO credentialResponse = VerifiableCredentialResponseDTO.fromIssuerConfig(
                        issuerConfig, "en", decryptedCredentialDTO.getId());
                credentialTypeDisplayName = credentialResponse.getCredentialTypeDisplayName();
                credentialTypeLogo = credentialResponse.getCredentialTypeLogo();
            }
        } catch (InvalidIssuerIdException | ApiNotAccessibleException e) {
            log.warn("Failed to fetch issuer config for issuerId: {}, credentialType: {}", issuerId, credentialType, e);
        }

        String format = decryptedCredentialDTO.getCredential().getFormat();
        List<String> publicClaims = null;
        List<String> sdClaims = null;

        if (CredentialFormat.isSdJwt(format)) {
            CredentialFormatHandler credentialFormatHandler = credentialFormatHandlerFactory.getHandler(format);
            @SuppressWarnings("unchecked")
            Map<String, Map<String, Object>> allClaims = (Map<String, Map<String, Object>>) (Map<?, ?>) credentialFormatHandler.extractAllCredentialProperties(decryptedCredentialDTO.getCredential());

            Map<String, Object> publicClaimsMap = allClaims.get(PUBLIC_CLAIMS);
            Map<String, Object> sdClaimsMap = allClaims.get(SD_CLAIMS);

            publicClaims = publicClaimsMap != null ? extractPublicClaimPaths(publicClaimsMap) : new ArrayList<>();
            sdClaims = sdClaimsMap != null ? extractSdClaimPaths(sdClaimsMap) : new ArrayList<>();
        } else if (CredentialFormat.isMdoc(format)) {
            publicClaims = new ArrayList<>();
            sdClaims = extractRequestedMdocClaimPaths(decryptedCredentialDTO, extractInputDescriptorMdocClaims(descriptor));
        }

        return CredentialDTO.builder()
                .credentialId(decryptedCredentialDTO.getId())
                .credentialTypeDisplayName(credentialTypeDisplayName)
                .credentialTypeLogo(credentialTypeLogo)
                .format(format)
                .claims(publicClaims)
                .sdClaims(sdClaims)
                .build();
    }

    /**
     * Indexes the library's per-credential evaluation result into a map of credentialId → matched ClaimsQuery list.
     * This is the source of truth for which claims were actually satisfied, accounting for {@code claim_sets}.
     */
    private Map<String, List<ClaimsQuery>> buildMatchedClaimsIndex(QueryMatchResult queryMatch) {
        if (queryMatch == null || queryMatch.getMatchingCredentials() == null) {
            return Collections.emptyMap();
        }
        Map<String, List<ClaimsQuery>> index = new LinkedHashMap<>();
        for (MatchingCredential mc : queryMatch.getMatchingCredentials()) {
            index.putIfAbsent(mc.getCredentialId(), mc.getMatchingClaims());
        }
        return index;
    }

    /**
     * DCQL-aware variant: builds a {@link CredentialDTO} whose {@code sdClaims} list is restricted
     * to the claims the library evaluated as matched ({@code MatchingCredential.getMatchingClaims()}),
     * not every claim in the query. This respects {@code claim_sets} resolution done by the library.
     */
    private CredentialDTO buildAvailableCredential(DecryptedCredentialDTO decryptedCredentialDTO, List<ClaimsQuery> matchedClaims) {
        String issuerId = decryptedCredentialDTO.getCredentialMetadata().getIssuerId();
        String credentialType = decryptedCredentialDTO.getCredentialMetadata().getCredentialType();

        String credentialTypeDisplayName = "Unknown Credential";
        String credentialTypeLogo = null;
        try {
            IssuerConfig issuerConfig = issuersService.getIssuerConfig(issuerId, credentialType);
            if (issuerConfig != null) {
                VerifiableCredentialResponseDTO credentialResponse = VerifiableCredentialResponseDTO.fromIssuerConfig(
                        issuerConfig, "en", decryptedCredentialDTO.getId());
                credentialTypeDisplayName = credentialResponse.getCredentialTypeDisplayName();
                credentialTypeLogo = credentialResponse.getCredentialTypeLogo();
            }
        } catch (InvalidIssuerIdException | ApiNotAccessibleException e) {
            log.warn("Failed to fetch issuer config for issuerId: {}, credentialType: {}", issuerId, credentialType, e);
        }

        String format = decryptedCredentialDTO.getCredential().getFormat();
        List<String> publicClaims = null;
        List<String> sdClaims = null;

        if (CredentialFormat.isSdJwt(format)) {
            CredentialFormatHandler credentialFormatHandler = credentialFormatHandlerFactory.getHandler(format);
            @SuppressWarnings("unchecked")
            Map<String, Map<String, Object>> allClaims = (Map<String, Map<String, Object>>) (Map<?, ?>) credentialFormatHandler.extractAllCredentialProperties(decryptedCredentialDTO.getCredential());

            Map<String, Object> publicClaimsMap = allClaims.get(PUBLIC_CLAIMS);
            Map<String, Object> sdClaimsMap = allClaims.get(SD_CLAIMS);

            publicClaims = publicClaimsMap != null ? extractPublicClaimPaths(publicClaimsMap) : new ArrayList<>();
            sdClaims = sdClaimsMap != null ? extractDcqlFilteredSdClaimPaths(sdClaimsMap, matchedClaims) : new ArrayList<>();
        } else if (CredentialFormat.isMdoc(format)) {
            publicClaims = new ArrayList<>();
            sdClaims = extractRequestedMdocClaimPaths(decryptedCredentialDTO, extractDcqlMdocClaims(matchedClaims));
        }

        return CredentialDTO.builder()
                .credentialId(decryptedCredentialDTO.getId())
                .credentialTypeDisplayName(credentialTypeDisplayName)
                .credentialTypeLogo(credentialTypeLogo)
                .format(format)
                .claims(publicClaims)
                .sdClaims(sdClaims)
                .build();
    }

    /**
     * mso_mdoc: every data element is selectively disclosable, so the UI gets one {@code sdClaims}
     * entry per requested element the credential holds, as {@code $['<namespace>']['<element>']}.
     * Elements the verifier did not ask for are left out, so they are never offered for sharing.
     */
    private List<String> extractRequestedMdocClaimPaths(DecryptedCredentialDTO decryptedCredentialDTO,
                                                        Set<MdocClaim> requestedClaims) {
        if (requestedClaims.isEmpty()) {
            return new ArrayList<>();
        }
        CredentialFormatHandler handler = credentialFormatHandlerFactory.getHandler(
                decryptedCredentialDTO.getCredential().getFormat());
        Map<String, ?> allProps = handler.extractAllCredentialProperties(decryptedCredentialDTO.getCredential());
        if (allProps == null || !(allProps.get(SD_CLAIM_VALUES) instanceof Map<?, ?> claimsByNamespace)) {
            return new ArrayList<>();
        }
        List<String> paths = new ArrayList<>();
        for (Map.Entry<?, ?> nsEntry : claimsByNamespace.entrySet()) {
            if (!(nsEntry.getValue() instanceof Map<?, ?> elements)) {
                continue;
            }
            String namespace = String.valueOf(nsEntry.getKey());
            for (Object element : elements.keySet()) {
                String elementIdentifier = String.valueOf(element);
                if (requestedClaims.contains(new MdocClaim(namespace, elementIdentifier))) {
                    paths.add(MdocSelectiveDisclosureUtil.toJsonPath(namespace, elementIdentifier));
                }
            }
        }
        return paths;
    }

    /** DCQL: an mdoc claims query path is {@code [namespace, elementIdentifier]}. */
    private Set<MdocClaim> extractDcqlMdocClaims(List<ClaimsQuery> matchedClaims) {
        Set<MdocClaim> claims = new LinkedHashSet<>();
        if (matchedClaims == null) {
            return claims;
        }
        for (ClaimsQuery claimsQuery : matchedClaims) {
            List<?> path = claimsQuery.getPath();
            if (path != null && path.size() == 2
                    && path.get(0) instanceof String namespace && path.get(1) instanceof String element) {
                claims.add(new MdocClaim(namespace, element));
            }
        }
        return claims;
    }

    /** Presentation Exchange: mdoc claims come from {@code constraints.fields[].path}, e.g. {@code $['org.iso.18013.5.1']['given_name']}. */
    private Set<MdocClaim> extractInputDescriptorMdocClaims(InputDescriptor descriptor) {
        Set<MdocClaim> claims = new LinkedHashSet<>();
        if (descriptor == null || descriptor.getConstraints() == null || descriptor.getConstraints().getFields() == null) {
            return claims;
        }
        descriptor.getConstraints().getFields().stream()
                .filter(Objects::nonNull)
                .filter(field -> field.getPath() != null)
                .flatMap(field -> field.getPath().stream())
                .map(MdocSelectiveDisclosureUtil::parse)
                .filter(Objects::nonNull)
                .forEach(claims::add);
        return claims;
    }

    private List<String> extractPublicClaimPaths(Map<String, Object> publicClaimsMap) {
        List<String> paths = new ArrayList<>();
        Object credentialSubject = publicClaimsMap.get(CREDENTIAL_SUBJECT);
        if (credentialSubject instanceof Map) {
            Map<String, Object> csMap = (Map<String, Object>) credentialSubject;
            collectPaths(csMap, "$", paths);
        } else {
            List<String> metadataKeys = Arrays.asList("vct", "cnf", "iss", "sub", "aud", "exp", "nbf", "iat", "jti", SD, "_sd_alg", "id");
            Map<String, Object> filteredMap = new HashMap<>(publicClaimsMap);
            metadataKeys.forEach(filteredMap::remove);
            collectPaths(filteredMap, "$", paths);
        }
        return paths;
    }

    private List<String> extractSdClaimPaths(Map<String, Object> sdClaimsMap) {
        List<String> paths = new ArrayList<>();
        for (String key : sdClaimsMap.keySet()) {
            String cleanKey = key.startsWith(CREDENTIAL_SUBJECT_PREFIX)
                    ? key.substring(CREDENTIAL_SUBJECT_PREFIX.length())
                    : key;
            paths.add(JSON_PATH_PREFIX + cleanKey);
        }
        return paths;
    }

    /**
     * Filters SD-JWT claim paths to only those present in the library's evaluated
     * {@code MatchingCredential.getMatchingClaims()} list. This ensures {@code sdClaims}
     * reflects exactly what the library determined was matched — including correct
     * {@code claim_sets} resolution — per the DCQL spec (OpenID4VP §6).
     */
    private List<String> extractDcqlFilteredSdClaimPaths(Map<String, Object> sdClaimsMap, List<ClaimsQuery> matchedClaims) {
        if (matchedClaims == null || matchedClaims.isEmpty()) {
            return new ArrayList<>();
        }

        Set<String> matchedPaths = matchedClaims.stream()
                .filter(cq -> cq.getPath() != null && !cq.getPath().isEmpty())
                .map(cq -> DcqlClaimSetHelper.buildJsonPath(cq.getPath()))
                .collect(Collectors.toCollection(LinkedHashSet::new));

        List<String> paths = new ArrayList<>();
        for (String key : sdClaimsMap.keySet()) {
            String cleanKey = key.startsWith(CREDENTIAL_SUBJECT_PREFIX)
                    ? key.substring(CREDENTIAL_SUBJECT_PREFIX.length())
                    : key;
            String jsonPath = JSON_PATH_PREFIX + cleanKey;
            if (matchedPaths.stream().anyMatch(queryPath -> DcqlClaimSetHelper.claimPathMatches(jsonPath, queryPath))) {
                paths.add(jsonPath);
            }
        }
        return paths;
    }

    private void collectPaths(Map<String, Object> publicClaimsMap, String prefix, List<String> paths) {
        for (Map.Entry<String, Object> entry : publicClaimsMap.entrySet()) {
            String key = entry.getKey();
            Object value = entry.getValue();

            if (SD.equals(key)) {
                continue;
            }

            String currentPath = prefix + "." + key;

            if (value instanceof Map) {
                collectPaths((Map<String, Object>) value, currentPath, paths);
            } else if (value instanceof List<?> listValue) {
                collectPathsFromList(listValue, currentPath, paths);
            } else {
                paths.add(currentPath);
            }
        }
    }

    private void collectPathsFromList(List<?> listValue, String currentPath, List<String> paths) {
        paths.add(currentPath);
        if (!hasUniformKeys(listValue)) {
            for (Object item : listValue) {
                if (item instanceof Map<?, ?> mapItem) {
                    collectPaths((Map<String, Object>) mapItem, currentPath, paths);
                }
            }
        }
    }

    private Set<String> extractFormatConstraintKeys(InputDescriptor descriptor) {
        Map<String, Map<String, List<String>>> format = descriptor.getFormat();
        if (format == null || format.isEmpty()) {
            return Collections.singleton(descriptor.getId());
        }

        Set<String> result = new HashSet<>();
        if (format.containsKey(CredentialFormat.VC_SD_JWT.getFormat()) || format.containsKey(CredentialFormat.DC_SD_JWT.getFormat())) {
            result.add(SD_JWT_ALG_VALUES_KEY);
        }
        if (format.containsKey(LDP_VC_FORMAT)) {
            result.add(PROOF_TYPE_KEY);
        }

        return result.isEmpty() ? Collections.singleton(descriptor.getId()) : result;
    }

    private boolean hasUniformKeys(List<?> list) {
        List<Set<Object>> keySets = list.stream()
                .filter(item -> item instanceof Map<?, ?>)
                .map(item -> {
                    Map<?, ?> m = (Map<?, ?>) item;
                    return new HashSet<Object>(m.keySet());
                })
                .collect(Collectors.toList());
    
        if (keySets.size() < 2 || keySets.size() != list.size()) {
            return false;
        }

        Set<Object> intersectionKeys = new HashSet<>(keySets.getFirst());
        keySets.forEach(intersectionKeys::retainAll);

        return !intersectionKeys.isEmpty();
    }
}