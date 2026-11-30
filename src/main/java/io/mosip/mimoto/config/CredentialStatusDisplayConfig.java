package io.mosip.mimoto.config;

import io.mosip.mimoto.model.CredentialDisplayStatus;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.util.Base64;
import java.util.Locale;

/**
 * Maps credential status display values to PDF/SVG color and icon assets.
 */
@Slf4j
@Component
public class CredentialStatusDisplayConfig {

    public String statusColor(CredentialDisplayStatus status) {
        return switch (resolveStatus(status)) {
            case REVOKED -> "#C62828";
            case SUSPENDED -> "#7866DF";
            case EXPIRED -> "#E65100";
            case PENDING -> "#5F6368";
            case VALID -> "#2E7D32";
        };
    }

    public String statusColor(String statusKey) {
        return statusColor(CredentialDisplayStatus.fromKey(statusKey));
    }

    public String statusIconDataUri(CredentialDisplayStatus status) {
        String statusIcon = switch (resolveStatus(status)) {
            case PENDING -> "pending.svg";
            case REVOKED -> "revoked.svg";
            case SUSPENDED -> "suspended.png";
            case EXPIRED -> "expired.svg";
            case VALID -> "valid.svg";
        };
        String mediaType = statusIcon.endsWith(".png") ? "image/png" : "image/svg+xml";
        try (InputStream in = getClass().getResourceAsStream("/status-icons/" + statusIcon)) {
            if (in == null) {
                log.warn("Status icon resource not found: {}", statusIcon);
                return "";
            }
            return "data:" + mediaType + ";base64," + Base64.getEncoder().encodeToString(in.readAllBytes());
        } catch (IOException e) {
            log.warn("Unable to load status icon {}", statusIcon, e);
            return "";
        }
    }

    public String statusIconDataUri(String statusKey) {
        return statusIconDataUri(CredentialDisplayStatus.fromKey(statusKey));
    }

    public String statusLabel(CredentialDisplayStatus status, String locale) {
        CredentialDisplayStatus resolvedStatus = resolveStatus(status);
        String language = normalizeLanguage(locale);
        return switch (language) {
            case "ar" -> switch (resolvedStatus) {
                case REVOKED -> "ملغى";
                case SUSPENDED -> "معلق";
                case EXPIRED -> "منتهي";
                case PENDING -> "قيد الانتظار";
                case VALID -> "صالح";
            };
            case "fr" -> switch (resolvedStatus) {
                case REVOKED -> "Révoqué";
                case SUSPENDED -> "Suspendu";
                case EXPIRED -> "Expiré";
                case PENDING -> "En attente";
                case VALID -> "Valide";
            };
            case "hi" -> switch (resolvedStatus) {
                case REVOKED -> "रद्द";
                case SUSPENDED -> "निलंबित";
                case EXPIRED -> "समाप्त";
                case PENDING -> "लंबित";
                case VALID -> "वैध";
            };
            case "kn" -> switch (resolvedStatus) {
                case REVOKED -> "ರದ್ದುಪಡಿಸಲಾಗಿದೆ";
                case SUSPENDED -> "ಅಮಾನತುಗೊಳಿಸಲಾಗಿದೆ";
                case EXPIRED -> "ಅವಧಿ ಮುಗಿದಿದೆ";
                case PENDING -> "ಬಾಕಿ ಇದೆ";
                case VALID -> "ಮಾನ್ಯ";
            };
            case "pt" -> switch (resolvedStatus) {
                case REVOKED -> "Revogado";
                case SUSPENDED -> "Suspenso";
                case EXPIRED -> "Expirado";
                case PENDING -> "Pendente";
                case VALID -> "Válido";
            };
            case "ta" -> switch (resolvedStatus) {
                case REVOKED -> "ரத்துசெய்யப்பட்டது";
                case SUSPENDED -> "இடைநிறுத்தப்பட்டது";
                case EXPIRED -> "காலாவதியானது";
                case PENDING -> "நிலுவையில்";
                case VALID -> "செல்லுபடியான";
            };
            default -> resolvedStatus.label();
        };
    }

    public String statusLabel(String statusKey, String locale) {
        return statusLabel(CredentialDisplayStatus.fromKey(statusKey), locale);
    }

    private CredentialDisplayStatus resolveStatus(CredentialDisplayStatus status) {
        return status == null ? CredentialDisplayStatus.VALID : status;
    }

    private String normalizeLanguage(String locale) {
        if (locale == null || locale.isBlank()) {
            return "en";
        }
        String trimmed = locale.trim().toLowerCase(Locale.ROOT);
        int separatorIdx = trimmed.indexOf('-');
        if (separatorIdx > 0) {
            return trimmed.substring(0, separatorIdx);
        }
        separatorIdx = trimmed.indexOf('_');
        if (separatorIdx > 0) {
            return trimmed.substring(0, separatorIdx);
        }
        return trimmed;
    }
}
