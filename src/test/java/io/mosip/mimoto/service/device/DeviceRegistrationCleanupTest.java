package io.mosip.mimoto.service.device;

import io.mosip.mimoto.config.device.DeviceIntegrityProperties;
import io.mosip.mimoto.config.device.DeviceIntegrityProperties.Mode;
import io.mosip.mimoto.model.DeviceRegistrationStatus;
import io.mosip.mimoto.repository.DeviceRegistrationRepository;
import org.junit.Before;
import org.junit.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

public class DeviceRegistrationCleanupTest {

    private static final Instant NOW = Instant.parse("2026-12-03T03:30:00Z");

    private DeviceRegistrationRepository repository;
    private DeviceIntegrityProperties properties;

    @Before
    public void setUp() {
        repository = mock(DeviceRegistrationRepository.class);
        properties = new DeviceIntegrityProperties();
        properties.setMode(Mode.ENFORCE);
    }

    private DeviceRegistrationCleanup cleanup() {
        return new DeviceRegistrationCleanup(repository, properties, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    public void should_deleteActiveRegistrationsUnusedForTheConfiguredDays_when_run() {
        properties.getCleanup().setUnusedDays(180);

        cleanup().removeUnusedRegistrations();

        verify(repository).deleteUnusedSince(DeviceRegistrationStatus.ACTIVE, Instant.parse("2026-06-06T03:30:00Z"));
    }

    @Test
    public void should_notDelete_when_deviceIntegrityIsOff() {
        properties.setMode(Mode.OFF);

        cleanup().removeUnusedRegistrations();

        verify(repository, never()).deleteUnusedSince(any(), any());
    }

    @Test
    public void should_notDelete_when_cleanupIsTurnedOff() {
        properties.getCleanup().setUnusedDays(0);

        cleanup().removeUnusedRegistrations();

        verify(repository, never()).deleteUnusedSince(any(), any());
    }
}
