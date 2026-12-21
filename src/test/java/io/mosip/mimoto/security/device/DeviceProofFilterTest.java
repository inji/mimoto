package io.mosip.mimoto.security.device;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.mosip.mimoto.config.device.DeviceIntegrityProperties;
import io.mosip.mimoto.config.device.DeviceIntegrityProperties.Mode;
import io.mosip.mimoto.exception.DeviceIntegrityException;
import io.mosip.mimoto.exception.ErrorConstants;
import io.mosip.mimoto.service.device.DeviceProofVerifier;
import org.junit.Before;
import org.junit.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

public class DeviceProofFilterTest {

    private static final String FORM = "grant_type=authorization_code&code=abc%2B1&redirect_uri=io.mosip.residentapp.inji%3A%2F%2Foauthredirect";

    @RestController
    static class EchoTokenController {
        @PostMapping(value = "/v2/get-token/{issuer}", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
        public Map<String, String> token(@RequestParam Map<String, String> params, @PathVariable("issuer") String issuer) {
            return Map.of("issuer", issuer, "code", params.get("code"), "redirect_uri", params.get("redirect_uri"));
        }
    }

    private DeviceProofVerifier verifier;
    private SimpleMeterRegistry meters;

    @Before
    public void setUp() {
        verifier = mock(DeviceProofVerifier.class);
        meters = new SimpleMeterRegistry();
    }

    private DeviceProofFilter filter(Mode mode) {
        DeviceIntegrityProperties properties = new DeviceIntegrityProperties();
        properties.setMode(mode);
        return new DeviceProofFilter(verifier, properties, meters);
    }

    private MockMvc mvc(Mode mode) {
        return MockMvcBuilders.standaloneSetup(new EchoTokenController())
                .addFilters(filter(mode))
                .build();
    }

    private void proofRejected() {
        when(verifier.verify(any(), anyString(), anyString(), any()))
                .thenThrow(new DeviceIntegrityException(ErrorConstants.DEVICE_NOT_REGISTERED, "unknown kid"));
    }

    private double count(String mode, String outcome) {
        var counter = meters.find("mimoto.device.proof").tags("mode", mode, "outcome", outcome).counter();
        return counter == null ? 0 : counter.count();
    }

    @Test
    public void should_passThroughWithoutChecking_when_modeOff() throws Exception {
        mvc(Mode.OFF).perform(post("/v2/get-token/issuerX").contentType(MediaType.APPLICATION_FORM_URLENCODED).content(FORM))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value("abc+1"));
        verifyNoInteractions(verifier);
    }

    @Test
    public void should_passAndRecord_when_monitorAndProofInvalid() throws Exception {
        proofRejected();

        mvc(Mode.MONITOR).perform(post("/v2/get-token/issuerX").contentType(MediaType.APPLICATION_FORM_URLENCODED).content(FORM))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value("abc+1"));
        assertEquals(1, count("monitor", "device_not_registered"));
    }

    @Test
    public void should_return401WithErrorCode_when_enforceAndProofInvalid() throws Exception {
        proofRejected();

        mvc(Mode.ENFORCE).perform(post("/v2/get-token/issuerX").contentType(MediaType.APPLICATION_FORM_URLENCODED).content(FORM))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("device_not_registered"))
                .andExpect(jsonPath("$.error_description").value(ErrorConstants.DEVICE_NOT_REGISTERED.getErrorMessage()));
        assertEquals(1, count("enforce", "device_not_registered"));
    }

    @Test
    public void should_hashExactBodyAndStillBindForm_when_enforceAndProofValid() throws Exception {
        when(verifier.verify(eq("the-proof"), eq("POST"), eq("/v2/get-token/issuerX"), eq(FORM.getBytes(StandardCharsets.UTF_8))))
                .thenReturn("thumbprint");

        mvc(Mode.ENFORCE).perform(post("/v2/get-token/issuerX").header(DeviceProofFilter.PROOF_HEADER, "the-proof")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED).content(FORM))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issuer").value("issuerX"))
                .andExpect(jsonPath("$.code").value("abc+1"))
                .andExpect(jsonPath("$.redirect_uri").value("io.mosip.residentapp.inji://oauthredirect"));
        verify(verifier).verify(eq("the-proof"), eq("POST"), eq("/v2/get-token/issuerX"), eq(FORM.getBytes(StandardCharsets.UTF_8)));
        assertEquals(1, count("enforce", "valid"));
    }

    @Test
    public void should_return503_when_enforceAndCheckFailsUnexpectedly() throws Exception {
        when(verifier.verify(any(), anyString(), anyString(), any())).thenThrow(new RuntimeException("db down"));

        mvc(Mode.ENFORCE).perform(post("/v2/get-token/issuerX").contentType(MediaType.APPLICATION_FORM_URLENCODED).content(FORM))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("server_unavailable"));
    }

    @Test
    public void should_rejectOversizedBody_when_enforce() throws Exception {
        mvc(Mode.ENFORCE).perform(post("/v2/get-token/issuerX").contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .content("code=" + "a".repeat(70 * 1024)))
                .andExpect(status().isPayloadTooLarge());
        verifyNoInteractions(verifier);
    }

    @Test
    public void should_passOversizedBodyIntactAndRecord_when_monitor() throws Exception {
        // padding first, so the controller only sees code if the whole body reached it
        String oversized = "pad=" + "a".repeat(70 * 1024) + "&" + FORM;

        mvc(Mode.MONITOR).perform(post("/v2/get-token/issuerX").contentType(MediaType.APPLICATION_FORM_URLENCODED).content(oversized))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value("abc+1"));
        verifyNoInteractions(verifier);
        assertEquals(1, count("monitor", "request_too_large"));
    }

    @Test
    public void should_passWholeChunkedOversizedBody_when_monitor() throws Exception {
        byte[] oversized = ("pad=" + "a".repeat(70 * 1024) + "&" + FORM).getBytes(StandardCharsets.UTF_8);
        MockHttpServletRequest chunked = new MockHttpServletRequest("POST", "/v2/get-token/issuerX") {
            @Override
            public long getContentLengthLong() {
                return -1;
            }
        };
        chunked.setContentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE);
        chunked.setContent(oversized);
        MockFilterChain chain = new MockFilterChain();

        filter(Mode.MONITOR).doFilter(chunked, new MockHttpServletResponse(), chain);

        assertArrayEquals(oversized, chain.getRequest().getInputStream().readAllBytes());
        verifyNoInteractions(verifier);
    }

    @Test
    public void should_return413_when_enforceAndChunkedBodyIsOversized() throws Exception {
        MockHttpServletRequest chunked = new MockHttpServletRequest("POST", "/v2/get-token/issuerX") {
            @Override
            public long getContentLengthLong() {
                return -1;
            }
        };
        chunked.setContentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE);
        chunked.setContent(("code=" + "a".repeat(70 * 1024)).getBytes(StandardCharsets.UTF_8));
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter(Mode.ENFORCE).doFilter(chunked, response, chain);

        assertEquals(413, response.getStatus());
        assertNull(chain.getRequest());
    }

    @Test
    public void should_return400_when_enforceAndFormEncodingIsMalformed() throws Exception {
        // %ZZ is not a valid percent-encoded byte
        mvc(Mode.ENFORCE).perform(post("/v2/get-token/issuerX").contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .content(FORM + "&bad=%ZZ"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"));
        verifyNoInteractions(verifier);
    }

    @Test
    public void should_passValidPairsAndRecord_when_monitorAndFormEncodingIsMalformed() throws Exception {
        mvc(Mode.MONITOR).perform(post("/v2/get-token/issuerX").contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .content(FORM + "&bad=%ZZ"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value("abc+1"));
        verifyNoInteractions(verifier);
        assertEquals(1, count("monitor", "malformed_request"));
    }

    @Test
    public void should_return401_when_enforceAndRequestHasQueryString() throws Exception {
        when(verifier.verify(any(), anyString(), anyString(), any())).thenReturn("thumbprint");

        mvc(Mode.ENFORCE).perform(post("/v2/get-token/issuerX?code=OTHER").header(DeviceProofFilter.PROOF_HEADER, "the-proof")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED).content(FORM))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_device_proof"));
    }

    @Test
    public void should_passAndRecord_when_monitorAndRequestHasQueryString() throws Exception {
        when(verifier.verify(any(), anyString(), anyString(), any())).thenReturn("thumbprint");

        mvc(Mode.MONITOR).perform(post("/v2/get-token/issuerX?code=OTHER").header(DeviceProofFilter.PROOF_HEADER, "the-proof")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED).content(FORM))
                .andExpect(status().isOk());
        assertEquals(1, count("monitor", "invalid_device_proof"));
    }
}
