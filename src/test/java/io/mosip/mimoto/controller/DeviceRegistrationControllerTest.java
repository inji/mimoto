package io.mosip.mimoto.controller;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.mosip.mimoto.exception.DeviceIntegrityException;
import io.mosip.mimoto.exception.ErrorConstants;
import io.mosip.mimoto.model.DevicePlatform;
import io.mosip.mimoto.service.device.DeviceNonceService;
import io.mosip.mimoto.service.device.DeviceRegistrationService;
import org.junit.Before;
import org.junit.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

public class DeviceRegistrationControllerTest {

    private static final String BODY = """
            {"platform":"ANDROID","nonce":"n","public_key_jwk":{"kty":"EC","crv":"P-256","x":"x","y":"y"},"integrity_token":"t"}""";

    private DeviceNonceService nonceService;
    private DeviceRegistrationService registrationService;
    private SimpleMeterRegistry meters;
    private MockMvc mockMvc;

    @Before
    public void setUp() {
        nonceService = mock(DeviceNonceService.class);
        registrationService = mock(DeviceRegistrationService.class);
        meters = new SimpleMeterRegistry();
        mockMvc = MockMvcBuilders.standaloneSetup(new DeviceRegistrationController(nonceService, registrationService, meters))
                .build();
    }

    private double count(String platform, String outcome) {
        var counter = meters.find(DeviceRegistrationController.METRIC).tags("platform", platform, "outcome", outcome).counter();
        return counter == null ? 0 : counter.count();
    }

    @Test
    public void should_returnNonceWithExpiryAndNoStore_when_nonceRequested() throws Exception {
        when(nonceService.issue()).thenReturn("abc");
        when(nonceService.ttlSeconds()).thenReturn(120L);

        mockMvc.perform(get("/device/nonce"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.nonce").value("abc"))
                .andExpect(jsonPath("$.expires_in").value(120));
    }

    @Test
    public void should_return201WithNoBody_when_registered() throws Exception {
        mockMvc.perform(post("/device/register").contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isCreated())
                .andExpect(content().string(""));

        verify(registrationService).register(eq(DevicePlatform.ANDROID), eq("n"),
                argThat(jwk -> jwk.contains("\"crv\":\"P-256\"")), eq("t"));
        assertEquals(1, count("android", "registered"));
    }

    @Test
    public void should_return400WithErrorCode_when_nonceInvalid() throws Exception {
        doThrow(new DeviceIntegrityException(ErrorConstants.INVALID_NONCE, "detail not exposed"))
                .when(registrationService).register(any(), any(), any(), any());

        mockMvc.perform(post("/device/register").contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_nonce"))
                .andExpect(jsonPath("$.error_description").value(ErrorConstants.INVALID_NONCE.getErrorMessage()));
        assertEquals(1, count("android", "invalid_nonce"));
    }

    @Test
    public void should_return403_when_deviceRevoked() throws Exception {
        doThrow(new DeviceIntegrityException(ErrorConstants.DEVICE_REVOKED, "revoked"))
                .when(registrationService).register(any(), any(), any(), any());

        mockMvc.perform(post("/device/register").contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("device_revoked"));
    }

    @Test
    public void should_return503_when_playIntegrityUnavailable() throws Exception {
        doThrow(new DeviceIntegrityException(ErrorConstants.SERVER_UNAVAILABLE, "timeout"))
                .when(registrationService).register(any(), any(), any(), any());

        mockMvc.perform(post("/device/register").contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isServiceUnavailable());
    }

    @Test
    public void should_return400_when_publicKeyMissing() throws Exception {
        mockMvc.perform(post("/device/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"platform\":\"ANDROID\",\"nonce\":\"n\",\"integrity_token\":\"t\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"));
        verifyNoInteractions(registrationService);
        assertEquals(1, count("android", "invalid_request"));
    }

    @Test
    public void should_countUnexpectedFailures_when_registrationThrows() {
        doThrow(new IllegalStateException("database unavailable"))
                .when(registrationService).register(any(), any(), any(), any());

        org.junit.jupiter.api.Assertions.assertThrows(Exception.class, () ->
                mockMvc.perform(post("/device/register").contentType(MediaType.APPLICATION_JSON).content(BODY)));
        assertEquals(1, count("android", "error"));
    }
}
