package io.mosip.mimoto.config.device;

import io.mosip.mimoto.config.device.DeviceIntegrityProperties.Mode;
import io.mosip.mimoto.service.device.DeviceNonceStore;
import io.mosip.mimoto.service.device.InMemoryDeviceNonceStore;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

public class DeviceIntegrityStartupCheckTest {

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private DeviceIntegrityProperties properties;
    private final DeviceNonceStore redisNonceStore = mock(DeviceNonceStore.class);

    @Before
    public void setUp() {
        properties = new DeviceIntegrityProperties();
        properties.setMode(Mode.ENFORCE);
    }

    @Test
    public void should_start_when_modeIsOffWithNothingConfigured() {
        properties.setMode(Mode.OFF);

        assertDoesNotThrow(() -> new DeviceIntegrityStartupCheck(properties, new InMemoryDeviceNonceStore()).check());
    }

    @Test
    public void should_start_when_onlyAndroidIsFullyConfigured() throws Exception {
        configureAndroid(folder.newFile("key.json"));

        assertDoesNotThrow(() -> new DeviceIntegrityStartupCheck(properties, redisNonceStore).check());
    }

    @Test
    public void should_start_when_onlyIosIsFullyConfigured() {
        configureIos();

        assertDoesNotThrow(() -> new DeviceIntegrityStartupCheck(properties, redisNonceStore).check());
    }

    @Test
    public void should_refuseToStart_when_noPlatformIsConfigured() {
        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> new DeviceIntegrityStartupCheck(properties, redisNonceStore).check());

        assertTrue(error.getMessage().contains("no platform is fully configured"), error.getMessage());
    }

    @Test
    public void should_refuseToStart_when_androidIsConfiguredOnlyInPart() {
        configureIos();
        // Package name without certificate digests or a service account key
        properties.getAndroid().setPackageName("io.mosip.residentapp");

        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> new DeviceIntegrityStartupCheck(properties, redisNonceStore).check());

        assertTrue(error.getMessage().contains("wallet.device-integrity.android.cert-sha256-digests"), error.getMessage());
    }

    @Test
    public void should_refuseToStart_when_theServiceAccountKeyFileCannotBeRead() {
        configureAndroid(new File(folder.getRoot(), "missing.json"));

        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> new DeviceIntegrityStartupCheck(properties, redisNonceStore).check());

        assertTrue(error.getMessage().contains("service-account-key-path"), error.getMessage());
    }

    @Test
    public void should_refuseToStart_when_iosIsConfiguredOnlyInPart() throws Exception {
        configureAndroid(folder.newFile("key.json"));
        properties.getIos().setTeamId("ABCDE12345");

        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> new DeviceIntegrityStartupCheck(properties, redisNonceStore).check());

        assertTrue(error.getMessage().contains("wallet.device-integrity.ios.bundle-id"), error.getMessage());
    }

    @Test
    public void should_refuseToStart_when_noncesAreInMemoryWithoutSingleInstance() {
        configureIos();

        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> new DeviceIntegrityStartupCheck(properties, new InMemoryDeviceNonceStore()).check());

        assertTrue(error.getMessage().contains("single-instance"), error.getMessage());
    }

    @Test
    public void should_start_when_noncesAreInMemoryAndSingleInstanceIsSet() {
        configureIos();
        properties.setSingleInstance(true);

        assertDoesNotThrow(() -> new DeviceIntegrityStartupCheck(properties, new InMemoryDeviceNonceStore()).check());
    }

    private void configureAndroid(File serviceAccountKey) {
        properties.getAndroid().setPackageName("io.mosip.residentapp");
        properties.getAndroid().setCertSha256Digests(List.of("Gfbh3GqA42jJsiagFSdbC8IpZh2-Q-1vxM_Wy8GL2kw"));
        properties.getGoogle().setServiceAccountKeyPath(serviceAccountKey.getAbsolutePath());
    }

    private void configureIos() {
        properties.getIos().setTeamId("ABCDE12345");
        properties.getIos().setBundleId("io.mosip.inji.wallet.mobileid");
    }
}
