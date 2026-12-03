package io.mosip.mimoto.service.device;

import io.mosip.mimoto.config.device.DeviceIntegrityProperties;
import io.mosip.mimoto.config.device.DeviceIntegrityProperties.Mode;
import io.mosip.mimoto.model.DeviceRegistrationStatus;
import io.mosip.mimoto.repository.DeviceRegistrationRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * Deletes active device registrations that have gone unused, since every reinstall registers a new key and leaves the
 * old row behind. Revoked rows are kept so a revoked key cannot register again after being cleaned up.
 * Each instance runs it; the delete is idempotent, so concurrent runs only remove the rows once.
 */
@Slf4j
@Component
public class DeviceRegistrationCleanup {

    private final DeviceRegistrationRepository repository;
    private final DeviceIntegrityProperties properties;
    private final Clock clock;

    @Autowired
    public DeviceRegistrationCleanup(DeviceRegistrationRepository repository, DeviceIntegrityProperties properties) {
        this(repository, properties, Clock.systemUTC());
    }

    DeviceRegistrationCleanup(DeviceRegistrationRepository repository, DeviceIntegrityProperties properties, Clock clock) {
        this.repository = repository;
        this.properties = properties;
        this.clock = clock;
    }

    @Scheduled(cron = "${wallet.device-integrity.cleanup.cron:0 30 3 * * *}")
    public void removeUnusedRegistrations() {
        int unusedDays = properties.getCleanup().getUnusedDays();
        if (properties.getMode() == Mode.OFF || unusedDays <= 0) {
            return;
        }
        Instant cutoff = clock.instant().minus(Duration.ofDays(unusedDays));
        int removed = repository.deleteUnusedSince(DeviceRegistrationStatus.ACTIVE, cutoff);
        log.info("Removed {} device registrations unused since {}", removed, cutoff);
    }
}
