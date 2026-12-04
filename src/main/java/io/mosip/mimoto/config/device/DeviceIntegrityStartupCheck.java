package io.mosip.mimoto.config.device;

import io.mosip.mimoto.config.device.DeviceIntegrityProperties.Mode;
import io.mosip.mimoto.service.device.DeviceNonceStore;
import io.mosip.mimoto.service.device.InMemoryDeviceNonceStore;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Stops mimoto from starting with device integrity on but a setting missing, instead of failing on the first
 * registration. At least one platform must be fully configured; a platform configured only in part is an error.
 */
@Slf4j
@Component
public class DeviceIntegrityStartupCheck {

    private static final String PREFIX = "wallet.device-integrity.";

    private final DeviceIntegrityProperties properties;
    private final DeviceNonceStore nonceStore;

    public DeviceIntegrityStartupCheck(DeviceIntegrityProperties properties, DeviceNonceStore nonceStore) {
        this.properties = properties;
        this.nonceStore = nonceStore;
    }

    @PostConstruct
    public void check() {
        if (properties.getMode() == Mode.OFF) {
            return;
        }
        List<String> problems = new ArrayList<>();
        List<String> androidMissing = missingAndroidSettings();
        List<String> iosMissing = missingIosSettings();
        boolean androidReady = androidMissing.isEmpty();
        boolean iosReady = iosMissing.isEmpty();

        if (!androidReady && !iosReady) {
            problems.add("no platform is fully configured; Android needs " + androidMissing + ", iOS needs " + iosMissing);
        }
        if (!androidReady && isAndroidStarted()) {
            problems.add("Android is configured only in part; missing " + androidMissing);
        }
        if (!iosReady && isIosStarted()) {
            problems.add("iOS is configured only in part; missing " + iosMissing);
        }
        if (nonceStore instanceof InMemoryDeviceNonceStore && !properties.isSingleInstance()) {
            problems.add("nonces are kept in memory, which is only correct for one mimoto instance; use Redis "
                    + "(spring.cache.type=redis) or set " + PREFIX + "single-instance=true");
        }
        if (!problems.isEmpty()) {
            throw new IllegalStateException("Device integrity is " + properties.getMode() + " but: "
                    + String.join("; ", problems));
        }
        log.info("Device integrity is {}: Android {}, iOS {}", properties.getMode(),
                androidReady ? "on" : "off", iosReady ? "on" : "off");
    }

    private List<String> missingAndroidSettings() {
        DeviceIntegrityProperties.Android android = properties.getAndroid();
        List<String> missing = new ArrayList<>();
        if (StringUtils.isBlank(android.getPackageName())) {
            missing.add(PREFIX + "android.package-name");
        }
        if (android.getCertSha256Digests().stream().allMatch(StringUtils::isBlank)) {
            missing.add(PREFIX + "android.cert-sha256-digests");
        }
        String keyPath = properties.getGoogle().getServiceAccountKeyPath();
        if (StringUtils.isBlank(keyPath) || !Files.isReadable(Path.of(keyPath))) {
            missing.add(PREFIX + "google.service-account-key-path (a readable key file)");
        }
        return missing;
    }

    private List<String> missingIosSettings() {
        DeviceIntegrityProperties.Ios ios = properties.getIos();
        List<String> missing = new ArrayList<>();
        if (StringUtils.isBlank(ios.getTeamId())) {
            missing.add(PREFIX + "ios.team-id");
        }
        if (StringUtils.isBlank(ios.getBundleId())) {
            missing.add(PREFIX + "ios.bundle-id");
        }
        return missing;
    }

    private boolean isAndroidStarted() {
        DeviceIntegrityProperties.Android android = properties.getAndroid();
        return StringUtils.isNotBlank(android.getPackageName())
                || android.getCertSha256Digests().stream().anyMatch(StringUtils::isNotBlank)
                || StringUtils.isNotBlank(properties.getGoogle().getServiceAccountKeyPath());
    }

    private boolean isIosStarted() {
        return StringUtils.isNotBlank(properties.getIos().getTeamId())
                || StringUtils.isNotBlank(properties.getIos().getBundleId());
    }
}
