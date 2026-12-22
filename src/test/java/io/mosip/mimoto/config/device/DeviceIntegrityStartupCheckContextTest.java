package io.mosip.mimoto.config.device;

import io.mosip.mimoto.service.device.InMemoryDeviceNonceStore;
import org.junit.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Starts a Spring context with the startup check and properties bound from wallet.device-integrity.*, as mimoto does.
 */
public class DeviceIntegrityStartupCheckContextTest {

    @Configuration
    @EnableConfigurationProperties(DeviceIntegrityProperties.class)
    static class BoundProperties {
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(BoundProperties.class)
            .withBean(InMemoryDeviceNonceStore.class)
            .withBean(DeviceIntegrityStartupCheck.class);

    @Test
    public void should_failToStart_when_enforceIsSetWithoutAnyPlatformSettings() {
        runner.withPropertyValues("wallet.device-integrity.mode=enforce", "wallet.device-integrity.single-instance=true")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalStateException.class)
                            .hasMessageContaining("no platform is fully configured");
                });
    }

    @Test
    public void should_start_when_enforceIsSetWithIosFullyConfigured() {
        runner.withPropertyValues("wallet.device-integrity.mode=enforce", "wallet.device-integrity.single-instance=true",
                        "wallet.device-integrity.ios.team-id=ABCDE12345",
                        "wallet.device-integrity.ios.bundle-id=io.mosip.inji.wallet.mobileid")
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    public void should_start_when_modeIsOff() {
        runner.run(context -> assertThat(context).hasNotFailed());
    }
}
