package io.mosip.mimoto.util.mdoc;

import co.nstant.in.cbor.CborDecoder;
import co.nstant.in.cbor.model.Array;
import co.nstant.in.cbor.model.ByteString;
import co.nstant.in.cbor.model.DataItem;
import co.nstant.in.cbor.model.Map;
import co.nstant.in.cbor.model.UnicodeString;
import io.mosip.biometrics.util.CommonUtil;
import lombok.extern.slf4j.Slf4j;

import java.io.ByteArrayInputStream;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;

/**
 * Image helpers for mdoc SVG display models, including CBOR recovery of portrait/signature bytes.
 * PixelPass CBOR→JSON corrupts byte strings; prefer original bytes from {@link #readOriginalMdoc}.
 */
@Slf4j
public final class MdocImages {

    public static final String EMPTY_IMAGE =
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII=";

    public static final String PORTRAIT_ELEMENT = "portrait";
    public static final String SIGNATURE_ELEMENT = "signature_usual_mark";

    private static final byte[] PNG_SIGNATURE = new byte[]{(byte) 137, 80, 78, 71, 13, 10, 26, 10};
    private static final long ENCODED_CBOR_TAG = 24L;

    private MdocImages() {
    }

    public enum ImageKind {
        PORTRAITS(PORTRAIT_ELEMENT, "portraits"),
        SIGNATURES(SIGNATURE_ELEMENT, "signatures");

        private final String elementIdentifier;
        private final String displayKey;

        ImageKind(String elementIdentifier, String displayKey) {
            this.elementIdentifier = elementIdentifier;
            this.displayKey = displayKey;
        }

        public String elementIdentifier() {
            return elementIdentifier;
        }

        public String displayKey() {
            return displayKey;
        }

        public static ImageKind forElement(String elementIdentifier) {
            if (PORTRAIT_ELEMENT.equals(elementIdentifier)) {
                return PORTRAITS;
            }
            if (SIGNATURE_ELEMENT.equals(elementIdentifier)) {
                return SIGNATURES;
            }
            return null;
        }
    }

    /** Images recovered from the original CBOR, keyed by namespace. */
    public record OriginalImages(
            java.util.Map<String, byte[]> portraits,
            java.util.Map<String, byte[]> signatures) {

        public static OriginalImages empty() {
            return new OriginalImages(java.util.Map.of(), java.util.Map.of());
        }

        public java.util.Map<String, byte[]> getImageBytes(ImageKind kind) {
            return kind == ImageKind.PORTRAITS ? portraits : signatures;
        }
    }

    /** docType and images read from the original base64url CBOR credential. */
    public record OriginalMdoc(String docType, OriginalImages images) {
    }

    /** Recovers docType and portrait/signature bytes from the original CBOR. */
    public static OriginalMdoc readOriginalMdoc(String encodedMdoc) {
        try {
            String normalized = encodedMdoc.trim().replace('-', '+').replace('_', '/');
            int padding = (4 - (normalized.length() % 4)) % 4;
            byte[] cborBytes = Base64.getDecoder().decode(normalized + "=".repeat(padding));
            DataItem document = selectDocument(decodeSingle(cborBytes));
            DataItem issuerSigned = readField(document, "issuerSigned");
            if (issuerSigned == null) {
                issuerSigned = document;
            }
            String docType = findDocType(document, issuerSigned);
            return new OriginalMdoc(docType, findImages(issuerSigned));
        } catch (Exception e) {
            log.debug("Binary mdoc image recovery unavailable: {}", e.getMessage());
            return new OriginalMdoc(null, OriginalImages.empty());
        }
    }

    /** Prefer {@code documents[0]} (DeviceResponse) when present; otherwise the root credential. */
    private static DataItem selectDocument(DataItem root) {
        DataItem documents = readField(root, "documents");
        if (documents instanceof Array docsArray) {
            for (DataItem doc : docsArray.getDataItems()) {
                if (doc instanceof Map) {
                    return doc;
                }
            }
        }
        return root;
    }

    /**
     * An image value as a JPEG/PNG data URI, or the empty image; never a remote URL or SVG.
     * ISO/IEC 18013-5 allows JPEG and JPEG2000 for portrait/signature; JPEG2000 is converted to JPEG.
     */
    public static String toImageDataUri(Object value) {
        byte[] bytes = toBytes(value);
        if (bytes == null || bytes.length == 0) {
            return EMPTY_IMAGE;
        }
        String mimeType = imageMimeType(bytes);
        if (mimeType != null) {
            return "data:image/" + mimeType + ";base64," + Base64.getEncoder().encodeToString(bytes);
        }
        if (isJpeg2000(bytes)) {
            try {
                byte[] jpegBytes = CommonUtil.convertJP2ToJPEGBytes(bytes);
                if (jpegBytes != null && jpegBytes.length > 0 && "jpeg".equals(imageMimeType(jpegBytes))) {
                    return "data:image/jpeg;base64," + Base64.getEncoder().encodeToString(jpegBytes);
                }
            } catch (Exception e) {
                log.warn("Failed to convert JPEG2000 mdoc image to JPEG: {}", e.getMessage());
            }
        }
        return EMPTY_IMAGE;
    }

    static byte[] toBytes(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof byte[] bytes) {
            return bytes;
        }
        if (value instanceof String text) {
            // Strip data-URI prefix, drop whitespace, and map base64url (-_) to standard base64 (+/).
            String normalizedBase64 = text
                    .replaceFirst("(?i)^data:image/(?:jpeg|jpg|png);base64,", "")
                    .replaceAll("\\s", "")
                    .replace('-', '+')
                    .replace('_', '/');
            if (normalizedBase64.isEmpty() || !normalizedBase64.matches("^[A-Za-z0-9+/]+={0,2}$")) {
                return null;
            }
            try {
                return Base64.getDecoder().decode(normalizedBase64);
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
        if (value instanceof Collection<?> collection) {
            byte[] bytes = new byte[collection.size()];
            int i = 0;
            for (Object item : collection) {
                if (!(item instanceof Number number)) {
                    return null;
                }
                int b = number.intValue();
                if (b < 0 || b > 255) {
                    return null;
                }
                bytes[i++] = (byte) b;
            }
            return bytes;
        }
        return null;
    }

    private static OriginalImages findImages(DataItem issuerSigned) {
        java.util.Map<String, byte[]> portraits = new LinkedHashMap<>();
        java.util.Map<String, byte[]> signatures = new LinkedHashMap<>();
        DataItem nameSpaces = readField(issuerSigned, "nameSpaces");
        if (!(nameSpaces instanceof Map nameSpacesMap)) {
            return new OriginalImages(portraits, signatures);
        }
        for (DataItem key : nameSpacesMap.getKeys()) {
            String namespace = asString(key);
            if (namespace == null) {
                continue;
            }
            DataItem itemsItem = nameSpacesMap.get(key);
            if (!(itemsItem instanceof Array items)) {
                continue;
            }
            for (DataItem item : items.getDataItems()) {
                // IssuerSignedItem is often CBOR tag 24 over a byte string; unwrap when present
                DataItem issuerSignedItem = item;
                if (item instanceof ByteString taggedBytes
                        && item.hasTag()
                        && item.getTag() != null
                        && item.getTag().getValue() == ENCODED_CBOR_TAG) {
                    try {
                        issuerSignedItem = decodeSingle(taggedBytes.getBytes());
                    } catch (Exception ignored) {
                        issuerSignedItem = item;
                    }
                }
                String elementId = asString(readField(issuerSignedItem, "elementIdentifier"));
                ImageKind kind = ImageKind.forElement(elementId);
                if (kind == null) {
                    continue;
                }
                DataItem value = readField(issuerSignedItem, "elementValue");
                if (value instanceof ByteString byteString) {
                    byte[] bytes = byteString.getBytes();
                    if (kind == ImageKind.PORTRAITS) {
                        portraits.put(namespace, bytes);
                    } else {
                        signatures.put(namespace, bytes);
                    }
                }
            }
        }
        return new OriginalImages(portraits, signatures);
    }

    private static String findDocType(DataItem document, DataItem issuerSigned) {
        String docType = asString(readField(document, "docType"));
        if (docType != null) {
            return docType;
        }
        DataItem issuerAuth = readField(issuerSigned, "issuerAuth");
        if (!(issuerAuth instanceof Array coseArray) || coseArray.getDataItems().size() < 3) {
            return null;
        }
        DataItem payload = coseArray.getDataItems().get(2);
        for (int depth = 0; depth < 4; depth++) {
            if (!(payload instanceof ByteString byteString)) {
                break;
            }
            try {
                payload = decodeSingle(byteString.getBytes());
            } catch (Exception e) {
                break;
            }
        }
        return asString(readField(payload, "docType"));
    }

    private static DataItem decodeSingle(byte[] bytes) throws Exception {
        List<DataItem> items = new CborDecoder(new ByteArrayInputStream(bytes)).decode();
        if (items == null || items.isEmpty()) {
            throw new IllegalArgumentException("Empty CBOR");
        }
        return items.get(0);
    }

    private static DataItem readField(DataItem value, String key) {
        if (!(value instanceof Map map)) {
            return null;
        }
        UnicodeString unicodeKey = new UnicodeString(key);
        DataItem direct = map.get(unicodeKey);
        if (direct != null) {
            return direct;
        }
        for (DataItem mapKey : map.getKeys()) {
            if (key.equals(asString(mapKey))) {
                return map.get(mapKey);
            }
        }
        return null;
    }

    private static String asString(DataItem item) {
        if (item instanceof UnicodeString unicodeString) {
            return unicodeString.getString();
        }
        if (item instanceof ByteString byteString) {
            return new String(byteString.getBytes());
        }
        return null;
    }

    private static String imageMimeType(byte[] bytes) {
        if (bytes.length >= 3 && (bytes[0] & 0xFF) == 0xFF && (bytes[1] & 0xFF) == 0xD8 && (bytes[2] & 0xFF) == 0xFF) {
            return "jpeg";
        }
        if (bytes.length >= PNG_SIGNATURE.length) {
            boolean png = true;
            for (int i = 0; i < PNG_SIGNATURE.length; i++) {
                if (bytes[i] != PNG_SIGNATURE[i]) {
                    png = false;
                    break;
                }
            }
            if (png) {
                return "png";
            }
        }
        return null;
    }

    /**
     * JPEG2000 file format ({@code jP  } signature box) or codestream ({@code SOC} {@code 0xFF4F}).
     */
    static boolean isJpeg2000(byte[] bytes) {
        if (bytes == null || bytes.length < 2) {
            return false;
        }
        // JPEG 2000 codestream: FF 4F
        if ((bytes[0] & 0xFF) == 0xFF && (bytes[1] & 0xFF) == 0x4F) {
            return true;
        }
        // JP2 file format: 00 00 00 0C 6A 50 20 20 ...
        return bytes.length >= 8
                && (bytes[0] & 0xFF) == 0x00
                && (bytes[1] & 0xFF) == 0x00
                && (bytes[2] & 0xFF) == 0x00
                && (bytes[3] & 0xFF) == 0x0C
                && (bytes[4] & 0xFF) == 0x6A
                && (bytes[5] & 0xFF) == 0x50
                && (bytes[6] & 0xFF) == 0x20
                && (bytes[7] & 0xFF) == 0x20;
    }
}
