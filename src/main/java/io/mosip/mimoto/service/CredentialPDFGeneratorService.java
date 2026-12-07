package io.mosip.mimoto.service;

import com.authlete.sd.Disclosure;
import com.authlete.sd.SDJWT;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.WriterException;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.itextpdf.html2pdf.ConverterProperties;
import com.itextpdf.html2pdf.HtmlConverter;
import com.itextpdf.html2pdf.resolver.font.DefaultFontProvider;
import com.itextpdf.kernel.pdf.PdfWriter;
import com.nimbusds.jose.util.Base64URL;
import io.mosip.injivcrenderer.InjiVcRenderer;
import io.mosip.mimoto.config.CredentialStatusDisplayConfig;
import io.mosip.mimoto.constant.CredentialFormat;
import io.mosip.mimoto.exception.CredentialPdfGenerationException;
import io.mosip.mimoto.exception.VPNotCreatedException;
import io.mosip.mimoto.constant.LdpVcV1Constants;
import io.mosip.mimoto.constant.LdpVcV2Constants;
import io.mosip.mimoto.constant.SdJwtVcConstants;
import io.mosip.mimoto.dto.IssuerDTO;
import io.mosip.mimoto.dto.mimoto.CredentialIssuerDisplayResponse;
import io.mosip.mimoto.dto.mimoto.CredentialSupportedDisplayResponse;
import io.mosip.mimoto.dto.mimoto.CredentialsSupportedResponse;
import io.mosip.mimoto.dto.mimoto.PdfCredentialStatus;
import io.mosip.mimoto.dto.mimoto.VCCredentialResponse;
import io.mosip.mimoto.dto.openid.presentation.PresentationDefinitionDTO;
import io.mosip.mimoto.model.CredentialDisplayStatus;
import io.mosip.mimoto.model.QRCodeType;
import io.mosip.mimoto.service.impl.PresentationServiceImpl;
import io.mosip.mimoto.util.LocaleUtils;
import io.mosip.mimoto.util.SvgFixerUtil;
import io.mosip.mimoto.util.Utilities;
import io.mosip.mimoto.util.mdoc.MdocDisplayModelBuilder;
import static io.mosip.mimoto.util.IssuerConfigUtil.toTitleCase;
import io.mosip.pixelpass.PixelPass;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.collections.CollectionUtils;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.Velocity;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringWriter;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.Stream;

@Slf4j
@Service
public class CredentialPDFGeneratorService {

    private static final String STATUS_NAMESPACE_KEY = "CredentialStatus";

    private record SelectedFace(String key, String face) {}

    private final ObjectMapper objectMapper;

    private final PresentationServiceImpl presentationService;

    private final Utilities utilities;

    private final PixelPass pixelPass;

    private final CredentialFormatHandlerFactory credentialFormatHandlerFactory;

    private final InjiVcRenderer injiVcRenderer;

    private final SvgFixerUtil svgFixerUtil;

    private final CredentialStatusDisplayConfig credentialStatusDisplayConfig;

    private final MdocDisplayModelBuilder mdocDisplayModelBuilder;

    public CredentialPDFGeneratorService(ObjectMapper objectMapper, PresentationServiceImpl presentationService, Utilities utilities, PixelPass pixelPass, CredentialFormatHandlerFactory credentialFormatHandlerFactory, InjiVcRenderer injiVcRenderer, SvgFixerUtil svgFixerUtil, CredentialStatusDisplayConfig credentialStatusDisplayConfig, MdocDisplayModelBuilder mdocDisplayModelBuilder) {
        this.objectMapper = objectMapper;
        this.presentationService = presentationService;
        this.utilities = utilities;
        this.pixelPass = pixelPass;
        this.credentialFormatHandlerFactory = credentialFormatHandlerFactory;
        this.injiVcRenderer = injiVcRenderer;
        this.svgFixerUtil = svgFixerUtil;
        this.credentialStatusDisplayConfig = credentialStatusDisplayConfig;
        this.mdocDisplayModelBuilder = mdocDisplayModelBuilder;
    }

    @Value("${mosip.inji.ovp.qrdata.pattern}")
    private String ovpQRDataPattern;

    @Value("${mosip.inji.qr.code.height:500}")
    Integer qrCodeHeight;

    @Value("${mosip.inji.qr.code.width:500}")
    Integer qrCodeWidth;

    @Value("${mosip.inji.qr.data.size.limit:4096}")
    Integer allowedQRDataSizeLimit;

    @Value("${mosip.injiweb.vc.subject.face.keys.order:image,face,photo,picture,portrait}")
    private String faceImageLookupKeys;

    @Value("${mosip.injiweb.mask.disclosures:true}")
    private boolean maskDisclosures;

    private static final String CLAIM_169_KEY = "claim169";
    
    public ByteArrayInputStream generatePdfForVerifiableCredential(String credentialConfigurationId, VCCredentialResponse vcCredentialResponse, IssuerDTO issuerDTO, CredentialsSupportedResponse credentialsSupportedResponse, String dataShareUrl, String credentialValidity, String locale, PdfCredentialStatus pdfStatus) throws IOException, WriterException {
        // Check if the credential can support SVG based rendering
        if (isSvgBasedRenderingSupported(vcCredentialResponse)) {
            log.info("Detected LDP VC v2 credential with svg template, using InjiVcRenderer for PDF generation");
            return generatePdfUsingSvgTemplate(vcCredentialResponse, issuerDTO, dataShareUrl, locale, pdfStatus);
        }

        Optional<String> mdocTemplateUrl = resolveMdocTemplateUrl(vcCredentialResponse);
        if (mdocTemplateUrl.isPresent()) {
            log.info("Detected mso_mdoc credential with SVG template, using InjiVcRenderer for PDF generation");
            return generatePdfUsingMdocSvgTemplate(
                    vcCredentialResponse, issuerDTO, dataShareUrl, mdocTemplateUrl.get(), locale, pdfStatus);
        }

        log.info("Using v1 data model flow for credential");
        // Get the appropriate processor based on format
        CredentialFormatHandler processor = credentialFormatHandlerFactory.getHandler(vcCredentialResponse.getFormat());

        // Extract credential properties using the specific processor
        Map<String, Object> credentialProperties = processor.extractCredentialClaims(vcCredentialResponse);

        // Load display properties using the specific processor
        LinkedHashMap<String, Map<CredentialIssuerDisplayResponse, Object>> displayProperties =
                processor.loadDisplayPropertiesFromWellknown(credentialProperties, credentialsSupportedResponse, locale);

        Map<String, Object> data = getPdfResourceFromVcProperties(displayProperties, credentialsSupportedResponse,
                vcCredentialResponse, issuerDTO, dataShareUrl, credentialValidity, locale, pdfStatus);

        return renderVCInCredentialTemplate(data, issuerDTO.getIssuer_id(), credentialConfigurationId);
    }

    private Optional<String> resolveMdocTemplateUrl(VCCredentialResponse vcCredentialResponse) {
        if (!CredentialFormat.MSO_MDOC.getFormat().equalsIgnoreCase(vcCredentialResponse.getFormat())) {
            return Optional.empty();
        }
        Object credential = vcCredentialResponse.getCredential();
        if (!(credential instanceof String encodedMdoc) || encodedMdoc.isBlank()) {
            return Optional.empty();
        }
        try {
            return mdocDisplayModelBuilder.resolveTemplateUrlForCredential(encodedMdoc);
        } catch (Exception e) {
            log.warn("Could not resolve mdoc SVG template; falling back to HTML PDF: {}", e.getMessage());
            return Optional.empty();
        }
    }

    private Map<String, Object> getPdfResourceFromVcProperties(
            LinkedHashMap<String, Map<CredentialIssuerDisplayResponse, Object>> displayProperties,
            CredentialsSupportedResponse credentialsSupportedResponse,
            VCCredentialResponse vcCredentialResponse,
            IssuerDTO issuerDTO,
            String dataShareUrl,
            String credentialValidity,
            String userLocale,
            PdfCredentialStatus pdfStatus) throws IOException, WriterException {

        Map<String, Object> data = new HashMap<>();

        CredentialSupportedDisplayResponse resolvedDisplay =
                Optional.ofNullable(credentialsSupportedResponse.getDisplay())
                        .filter(list -> !list.isEmpty())
                        .map(list -> list.stream()
                                .filter(d -> LocaleUtils.matchesLocale(d.getLocale(), userLocale))
                                .findFirst()
                                .orElseGet(list::getFirst))
                        .orElse(null);

        String backgroundColor = resolvedDisplay != null ? resolvedDisplay.getBackgroundColor() : null;
        String backgroundImage = resolvedDisplay != null && resolvedDisplay.getBackgroundImage() != null
                ? resolvedDisplay.getBackgroundImage().getUri() : null;
        String textColor = resolvedDisplay != null ? resolvedDisplay.getTextColor() : null;
        String credentialSupportedType = resolvedDisplay != null ? resolvedDisplay.getName() : null;

        SelectedFace selectedFace = extractFace(vcCredentialResponse);
        Set<String> disclosures = resolveDisclosures(vcCredentialResponse);
        RowPropertiesResult rowResult = buildRowProperties(displayProperties, selectedFace.key(), disclosures);
        String qrCodeImage = generateQRCode(issuerDTO, vcCredentialResponse, dataShareUrl);
        boolean isSdJwtWithDisclosures = CredentialFormat.VC_SD_JWT.getFormat().equals(vcCredentialResponse.getFormat())
                && CollectionUtils.isNotEmpty(disclosures);

        data.put("isMaskedOn", maskDisclosures);
        data.put("isSdJwtWithDisclosures", isSdJwtWithDisclosures);
        data.put("qrCodeImage", qrCodeImage);
        data.put("credentialValidity", credentialValidity);
        data.put("logoUrl", issuerDTO.getDisplay().stream().map(d -> d.getLogo().getUrl()).findFirst().orElse(""));
        data.put("rowProperties", rowResult.rowProperties());
        data.put("disclosures", rowResult.disclosuresProps());
        data.put("textColor", textColor);
        data.put("backgroundColor", backgroundColor);
        data.put("backgroundImage", backgroundImage);
        data.put("titleName", credentialSupportedType);
        data.put("face", selectedFace.face());
        CredentialDisplayStatus displayStatus = pdfStatus.status();
        data.put("status", credentialStatusDisplayConfig.statusLabel(displayStatus, userLocale));
        data.put("statusIcon", credentialStatusDisplayConfig.statusIconDataUri(displayStatus));
        data.put("statusColor", credentialStatusDisplayConfig.statusColor(displayStatus));
        return data;
    }

    private Set<String> resolveDisclosures(VCCredentialResponse vcCredentialResponse) {
        if (CredentialFormat.VC_SD_JWT.getFormat().equals(vcCredentialResponse.getFormat())) {
            SDJWT sdjwt = SDJWT.parse((String) vcCredentialResponse.getCredential());
            return sdjwt.getDisclosures().stream()
                    .map(Disclosure::getClaimName)
                    .collect(Collectors.toSet());
        }
        return new LinkedHashSet<>();
    }

    private record RowPropertiesResult(
            LinkedHashMap<String, Object> rowProperties,
            LinkedHashMap<String, String> disclosuresProps) {}

    private RowPropertiesResult buildRowProperties(
            LinkedHashMap<String, Map<CredentialIssuerDisplayResponse, Object>> displayProperties,
            String selectedFaceKey,
            Set<String> disclosures) {
        LinkedHashMap<String, Object> rowProperties = new LinkedHashMap<>();
        LinkedHashMap<String, String> disclosuresProps = new LinkedHashMap<>();
        displayProperties.forEach((key, valueMap) -> {
            boolean isFaceKey = selectedFaceKey != null && key.trim().equals(selectedFaceKey);
            valueMap.forEach((display, val) -> {
                String displayName = display.getName();
                String locale = display.getLocale();
                Object formattedVal = formatValue(val, locale);
                if (disclosures.contains(key)) {
                    disclosuresProps.put(key, displayName);
                    if (maskDisclosures && formattedVal instanceof String s) {
                        formattedVal = Utilities.maskValue(s);
                    }
                }
                if (!isFaceKey && displayName != null) {
                    rowProperties.put(key, Map.of(displayName, formattedVal));
                }
            });
        });
        return new RowPropertiesResult(rowProperties, disclosuresProps);
    }

    private String generateQRCode(IssuerDTO issuerDTO, VCCredentialResponse vcCredentialResponse, String dataShareUrl)
            throws IOException, WriterException {
        if (QRCodeType.OnlineSharing.equals(issuerDTO.getQr_code_type())) {
            return constructQRCodeWithAuthorizeRequest(vcCredentialResponse, dataShareUrl);
        }
        if (QRCodeType.EmbeddedVC.equals(issuerDTO.getQr_code_type())) {
            String claim169Qr = extractClaim169Qr(vcCredentialResponse);
            return claim169Qr.isEmpty() ? constructQRCodeWithVCData(vcCredentialResponse) : constructQRCode(claim169Qr);
        }
        return "";
    }

    private String extractClaim169Qr(VCCredentialResponse vcCredentialResponse) {
        CredentialFormatHandler credentialFormatHandler = credentialFormatHandlerFactory.getHandler(vcCredentialResponse.getFormat());
        Map<String, Object> credentialSubject = credentialFormatHandler.extractCredentialClaims(vcCredentialResponse);
        Object claim169QrObj = credentialSubject.get(CLAIM_169_KEY);
        if (claim169QrObj instanceof Map<?, ?> claim169Map) {
            if (!claim169Map.isEmpty()) {
                Object firstValue = claim169Map.values().iterator().next();
                return firstValue != null ? firstValue.toString() : "";
            }
            return "";
        }
        return "";
    }

    private SelectedFace extractFace(VCCredentialResponse vcCredentialResponse) {
        // Use the appropriate credentialFormatHandler to extract credential properties
        CredentialFormatHandler credentialFormatHandler = credentialFormatHandlerFactory.getHandler(vcCredentialResponse.getFormat());
        Map<String, Object> credentialSubject = credentialFormatHandler.extractCredentialClaims(vcCredentialResponse);

        // handling face extraction based on configured keys
        List<String> faceKeys = Arrays.asList(faceImageLookupKeys.split(","));
        for (String faceKey : faceKeys) {
            String trimmedKey = faceKey.trim();
            Object faceValue = credentialSubject.get(trimmedKey);
            if (faceValue != null && !faceValue.toString().isEmpty()) {
                log.debug("Found face data using key: '{}'", trimmedKey);
                // Return the trimmedKey directly
                return new SelectedFace(trimmedKey, faceValue.toString());
            }
        }
        return new SelectedFace(null, null);
    }

    private List<Map<String, String>> parseCborMapEntry(String kvPairs) {
        return Arrays.stream(kvPairs.split(", "))
                .filter(pair -> pair.indexOf('=') >= 0)
                .map(pair -> {
                    int eqIdx = pair.indexOf('=');
                    Map<String, String> entry = new LinkedHashMap<>();
                    entry.put("label", toTitleCase(pair.substring(0, eqIdx).trim()));
                    entry.put("value", pair.substring(eqIdx + 1).trim());
                    return entry;
                })
                .collect(Collectors.toList());
    }

    private Object formatValue(Object val, String locale) {
        if (val instanceof Map) {
            return Optional.ofNullable(Stream.of(
                                    ((Map<?, ?>) val).get(LdpVcV2Constants.VALUE),
                                    ((Map<?, ?>) val).get(LdpVcV1Constants.VALUE),
                                    ((Map<?, ?>) val).get(SdJwtVcConstants.VALUE)
                            ).filter(Objects::nonNull)
                            .findFirst()
                            .orElse(null))
                    .map(Object::toString)
                    .orElse("");
        } else if (val instanceof List) {
            List<?> list = (List<?>) val;
            if (list.isEmpty()) return "";
            if (list.getFirst() instanceof String) {
                return String.join(", ", (List<String>) list);
            } else if (list.getFirst() instanceof Map<?, ?>) {
                return list.stream()
                        .filter(Objects::nonNull)
                        .map(item -> (Map<?, ?>) item)
                        .filter(m -> {
                            Object lang = Stream.of(
                                            m.get(LdpVcV2Constants.LANGUAGE),
                                            m.get(LdpVcV1Constants.LANGUAGE),
                                            m.get(SdJwtVcConstants.LANGUAGE)
                                    ).filter(Objects::nonNull)
                                    .findFirst()
                                    .orElse(null);

                            return lang != null && LocaleUtils.matchesLocale(lang.toString(), locale);
                        })
                        .map(m -> {
                            Object value = Stream.of(
                                            m.get(LdpVcV2Constants.VALUE),
                                            m.get(LdpVcV1Constants.VALUE),
                                            m.get(SdJwtVcConstants.VALUE)
                                    ).filter(Objects::nonNull)
                                    .findFirst()
                                    .orElse(null);

                            return value != null ? value.toString() : null;
                        })
                        .filter(Objects::nonNull)
                        .findFirst()
                        .orElse("");
            }
        } else if (val instanceof String strVal) {
            // PixelPass stringifies complex CBOR types using Java's toString:
            // single entry: {key=value, ...}  multiple entries: [{key=value, ...}, {key=value, ...}]
            if (strVal.startsWith("{") && strVal.endsWith("}") && strVal.contains("=")) {
                Map<String, Object> cborWrapper = new LinkedHashMap<>();
                cborWrapper.put("entries", parseCborMapEntry(strVal.substring(1, strVal.length() - 1)));
                return cborWrapper;
            } else if (strVal.startsWith("[") && strVal.endsWith("]") && strVal.contains("=")) {
                String inner = strVal.substring(1, strVal.length() - 1);
                List<Map<String, String>> allEntries = Arrays.stream(inner.split("},\\s*\\{"))
                        .map(entry -> entry.replaceAll("^\\{|\\}$", ""))
                        .flatMap(entry -> parseCborMapEntry(entry).stream())
                        .collect(Collectors.toList());
                Map<String, Object> cborWrapper = new LinkedHashMap<>();
                cborWrapper.put("entries", allEntries);
                return cborWrapper;
            }
            return strVal;
        }
        return val != null ? val.toString() : "";
    }

    private ByteArrayInputStream renderVCInCredentialTemplate(Map<String, Object> data, String issuerId, String credentialConfigurationId) {
        String credentialTemplate = utilities.getCredentialSupportedTemplateString(issuerId, credentialConfigurationId);
        Properties props = new Properties();
        props.setProperty("resource.loader", "class");
        props.setProperty("class.resource.loader.class", "org.apache.velocity.runtime.resource.loader.ClasspathResourceLoader");
        Velocity.init(props);
        VelocityContext velocityContext = new VelocityContext(data);

        StringWriter writer = new StringWriter();
        Velocity.evaluate(velocityContext, writer, "Credential Template", credentialTemplate);

        String mergedHtml = writer.toString();
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();

        PdfWriter pdfwriter = new PdfWriter(outputStream);
        DefaultFontProvider defaultFont = new DefaultFontProvider(true, false, false);
        ConverterProperties converterProperties = new ConverterProperties();
        converterProperties.setFontProvider(defaultFont);
        HtmlConverter.convertToPdf(mergedHtml, pdfwriter, converterProperties);
        return new ByteArrayInputStream(outputStream.toByteArray());
    }

    private String constructQRCodeWithVCData(VCCredentialResponse vcCredentialResponse) throws JsonProcessingException, WriterException {
        String qrData = pixelPass.generateQRData(objectMapper.writeValueAsString(vcCredentialResponse.getCredential()), "");
        if (allowedQRDataSizeLimit > qrData.length()) {
            return constructQRCode(qrData);
        }
        return "";
    }

    private String constructQRCodeWithAuthorizeRequest(VCCredentialResponse vcCredentialResponse, String dataShareUrl) throws WriterException, JsonProcessingException {
        String qrData;
        try {
            qrData = buildOnlineSharingQrData(vcCredentialResponse, dataShareUrl);
        } catch (VPNotCreatedException e) {
            log.warn("Skipping OnlineSharing QR: could not build a valid presentation request for format {}", vcCredentialResponse.getFormat());
            return "";
        }
        log.info("OnlineSharing QR payload length: {}", qrData.length());
        if (qrData.length() >= allowedQRDataSizeLimit) {
            log.warn("OnlineSharing QR payload exceeds allowed size limit {}. Skipping QR generation.", allowedQRDataSizeLimit);
            return "";
        }
        return constructQRCode(qrData);
    }

    private String buildOnlineSharingQrData(VCCredentialResponse vcCredentialResponse, String dataShareUrl) throws JsonProcessingException {
        PresentationDefinitionDTO presentationDefinitionDTO = presentationService.constructPresentationDefinition(vcCredentialResponse);
        String presentationString = objectMapper.writeValueAsString(presentationDefinitionDTO);
        Map<String, Object> dcqlQuery = presentationService.constructDcqlQuery(vcCredentialResponse);
        String dcqlString = objectMapper.writeValueAsString(dcqlQuery);
        return String.format(
                ovpQRDataPattern,
                URLEncoder.encode(dataShareUrl, StandardCharsets.UTF_8),
                URLEncoder.encode(presentationString, StandardCharsets.UTF_8),
                URLEncoder.encode(dcqlString, StandardCharsets.UTF_8));
    }

    private String constructQRCode(String qrData) throws WriterException {
        QRCodeWriter qrCodeWriter = new QRCodeWriter();
        BitMatrix bitMatrix = qrCodeWriter.encode(qrData, BarcodeFormat.QR_CODE, qrCodeWidth, qrCodeHeight);
        BufferedImage qrImage = MatrixToImageWriter.toBufferedImage(bitMatrix);
        return Utilities.encodeToString(qrImage, "png");
    }

    private boolean isSvgBasedRenderingSupported(VCCredentialResponse vcCredentialResponse) {
        if (!CredentialFormat.LDP_VC.getFormat().equals(vcCredentialResponse.getFormat())) {
            return false;
        }

        Object credentialPayload = vcCredentialResponse.getCredential();
        if (!(credentialPayload instanceof Map<?, ?>)) return false;

        @SuppressWarnings("unchecked")
        Map<String, Object> credentialPayloadMap = (Map<String, Object>) credentialPayload;

        return containsV2Context(credentialPayloadMap)
                && containsSvgTemplate(credentialPayloadMap);
    }

    private boolean containsV2Context(Map<String, Object> credentialPayloadMap) {
        Object contextField = credentialPayloadMap.get(LdpVcV2Constants.CONTEXT);

        if (contextField instanceof List<?> contextList)
            return contextList.stream().anyMatch(entry -> LdpVcV2Constants.V2_CONTEXT_URL.equals(entry.toString()));

        return false;
    }

    private boolean containsSvgTemplate(Map<String, Object> credentialPayloadMap) {
        Object renderMethod = credentialPayloadMap.get(LdpVcV2Constants.RENDER_METHOD);
        if (renderMethod instanceof List<?> renderMethodList) {
            return renderMethodList.stream().allMatch(entry -> {
                if (!(entry instanceof Map<?, ?> renderMethodProperties)) return false;

                String renderSuite = (String) renderMethodProperties.get(LdpVcV2Constants.RENDER_SUITE);
                return renderMethodProperties.containsKey(LdpVcV2Constants.TEMPLATE) && LdpVcV2Constants.SVG_MUSTACHE_RENDER_SUITE.equals(renderSuite);
            });
        }
        if (renderMethod instanceof Map<?, ?> renderMethodMap) {
            String renderSuite = (String) renderMethodMap.get(LdpVcV2Constants.RENDER_SUITE);
            return renderMethodMap.containsKey(LdpVcV2Constants.TEMPLATE) && LdpVcV2Constants.SVG_MUSTACHE_RENDER_SUITE.equals(renderSuite);
        }

        return false;
    }

    private ByteArrayInputStream generatePdfUsingSvgTemplate(VCCredentialResponse vcCredentialResponse, IssuerDTO issuerDTO, String dataShareUrl, String locale, PdfCredentialStatus pdfStatus) {
        try {
            Object credentialPayload = vcCredentialResponse.getCredential();
            // Copy the VC and set namespaced display status so issuer SVG placeholders can
            // render status without overwriting original credentialSubject claims.
            if (credentialPayload instanceof Map<?, ?> credentialMap) {
                Map<String, Object> credential = new LinkedHashMap<>();
                credentialMap.forEach((key, value) -> credential.put(String.valueOf(key), value));
                Object credentialSubject = credential.get("credentialSubject");
                if (credentialSubject instanceof List<?> subjects) {
                    credential.put("credentialSubject", subjects.stream()
                            .map(item -> enrichSubjectWithStatus(item, locale, pdfStatus))
                            .toList());
                } else {
                    credential.put("credentialSubject", enrichSubjectWithStatus(credentialSubject, locale, pdfStatus));
                }
                credentialPayload = credential;
            }
            String credentialJsonString = objectMapper.writeValueAsString(credentialPayload);
            return renderSvgJsonToPdf(credentialJsonString, vcCredentialResponse, issuerDTO, dataShareUrl, "v2 credential");
        } catch (CredentialPdfGenerationException e) {
            throw e;
        } catch (Exception e) {
            log.error("Error generating PDF for v2 credential using InjiVcRenderer: {}", e.getMessage(), e);
            throw new CredentialPdfGenerationException("PDF_GEN_002", "Failed to generate PDF for v2 credential: " + e.getMessage(), e);
        }
    }

    /**
     * Renders an mso_mdoc credential via hosted SVG Mustache templates.
     * InjiVcRenderer only accepts LDP_VC, so a display model is passed instead of the raw mdoc.
     */
    private ByteArrayInputStream generatePdfUsingMdocSvgTemplate(
            VCCredentialResponse vcCredentialResponse,
            IssuerDTO issuerDTO,
            String dataShareUrl,
            String templateUrl,
            String locale,
            PdfCredentialStatus pdfStatus) {
        try {
            String encodedMdoc = ((String) vcCredentialResponse.getCredential()).trim();
            Map<String, Object> displayModel = new LinkedHashMap<>(
                    mdocDisplayModelBuilder.buildDisplayModel(encodedMdoc, templateUrl));
            // Same CredentialStatus shape as LDP SVG so mdoc templates can bind status placeholders
            displayModel.put(STATUS_NAMESPACE_KEY, buildCredentialStatusDisplay(locale, pdfStatus));
            String displayModelJson = objectMapper.writeValueAsString(displayModel);
            return renderSvgJsonToPdf(displayModelJson, vcCredentialResponse, issuerDTO, dataShareUrl, "mdoc credential");
        } catch (CredentialPdfGenerationException e) {
            throw e;
        } catch (Exception e) {
            log.error("Error generating PDF for mdoc credential using InjiVcRenderer: {}", e.getMessage(), e);
            throw new CredentialPdfGenerationException("PDF_GEN_002", "Failed to generate PDF for mdoc credential: " + e.getMessage(), e);
        }
    }

    /**
     * Shared SVG→PDF path: optional QR, InjiVcRenderer Mustache render, SVG fixups, PDF convert.
     * Pass {@code ""} (never {@code null}) when QR should be omitted so the renderer does not
     * auto-build a QR from {@code displayJson} (unsafe for mdoc display models).
     */
    private ByteArrayInputStream renderSvgJsonToPdf(
            String displayJson,
            VCCredentialResponse vcCredentialResponse,
            IssuerDTO issuerDTO,
            String dataShareUrl,
            String credentialLabel) throws Exception {
        String qrCodeData = resolveSvgQrCodeData(vcCredentialResponse, issuerDTO, dataShareUrl);

        List<Object> generatedSvgObjects = injiVcRenderer.generateCredentialDisplayContent(
                io.mosip.injivcrenderer.constants.CredentialFormat.LDP_VC, null, displayJson, qrCodeData);

        if (generatedSvgObjects.isEmpty()) {
            throw new CredentialPdfGenerationException("PDF_GEN_001", "No SVG content generated for " + credentialLabel);
        }

        List<String> svgStrings = generatedSvgObjects.stream()
                .map(Object::toString)
                .map(svgFixerUtil::addMissingOffsetToStopElements)
                .toList();

        log.debug("Fixed {} SVG elements for PDF conversion ({})", svgStrings.size(), credentialLabel);

        String base64PdfContent = injiVcRenderer.convertSvgToPdf(svgStrings);
        byte[] decodedPdfBytes = Base64URL.from(base64PdfContent).decode();
        return new ByteArrayInputStream(decodedPdfBytes);
    }

    /**
     * Builds QR payload for SVG templates. Same policy as HTML PDF: OnlineSharing OVP string,
     * EmbeddedVC from the original credential (not display JSON), otherwise no QR.
     */
    private String resolveSvgQrCodeData(
            VCCredentialResponse vcCredentialResponse,
            IssuerDTO issuerDTO,
            String dataShareUrl) throws JsonProcessingException {
        if (QRCodeType.OnlineSharing.equals(issuerDTO.getQr_code_type())) {
            try {
                String qrCodeData = buildOnlineSharingQrData(vcCredentialResponse, dataShareUrl);
                log.info("OnlineSharing SVG QR payload length: {}", qrCodeData.length());
                if (qrCodeData.length() >= allowedQRDataSizeLimit) {
                    log.warn("OnlineSharing SVG QR payload exceeds allowed size limit {}. Skipping QR embedding.", allowedQRDataSizeLimit);
                    return "";
                }
                return qrCodeData;
            } catch (VPNotCreatedException e) {
                log.warn("Skipping OnlineSharing SVG QR: could not build a valid presentation request for format {}",
                        vcCredentialResponse.getFormat());
                return "";
            }
        }
        if (QRCodeType.EmbeddedVC.equals(issuerDTO.getQr_code_type())) {
            // QR from original credential; display JSON is only for Mustache placeholders
            String qrCodeData = pixelPass.generateQRData(
                    objectMapper.writeValueAsString(vcCredentialResponse.getCredential()), "");
            if (qrCodeData.length() >= allowedQRDataSizeLimit) {
                log.warn("EmbeddedVC SVG QR payload exceeds allowed size limit {}. Skipping QR embedding.", allowedQRDataSizeLimit);
                return "";
            }
            return qrCodeData;
        }
        return "";
    }

    private Map<String, Object> enrichSubjectWithStatus(Object subjectPayload, String locale, PdfCredentialStatus pdfStatus) {
        Map<String, Object> subject = new LinkedHashMap<>();
        if (subjectPayload instanceof Map<?, ?> subjectMap) {
            subjectMap.forEach((key, value) -> subject.put(String.valueOf(key), value));
        }
        subject.put(STATUS_NAMESPACE_KEY, buildCredentialStatusDisplay(locale, pdfStatus));
        return subject;
    }

    private Map<String, Object> buildCredentialStatusDisplay(String locale, PdfCredentialStatus pdfStatus) {
        CredentialDisplayStatus displayStatus = pdfStatus.status();
        Map<String, Object> statusDisplay = new LinkedHashMap<>();
        statusDisplay.put("value", credentialStatusDisplayConfig.statusLabel(displayStatus, locale));
        statusDisplay.put("color", credentialStatusDisplayConfig.statusColor(displayStatus));
        statusDisplay.put("icon", credentialStatusDisplayConfig.statusIconDataUri(displayStatus));
        return statusDisplay;
    }
}
