package io.mosip.mimoto.util.mdoc;

import co.nstant.in.cbor.CborDecoder;
import co.nstant.in.cbor.model.Array;
import co.nstant.in.cbor.model.ByteString;
import co.nstant.in.cbor.model.DataItem;
import co.nstant.in.cbor.model.Map;
import co.nstant.in.cbor.model.UnicodeString;
import lombok.extern.slf4j.Slf4j;

import java.io.ByteArrayInputStream;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;

/**
 * Recovers portrait / signature bytes and docType from the original base64url CBOR mdoc.
 * PixelPass JSON decoding corrupts binary element values.
 */
@Slf4j
public final class MdocBinaryImageReader {

    private static final long ENCODED_CBOR_TAG = 24L;

    private MdocBinaryImageReader() {
    }

    public record OriginalMdoc(String docType, MdocImages.OriginalImages images) {
    }

    public static OriginalMdoc readOriginalMdoc(String encodedMdoc) {
        try {
            byte[] cborBytes = decodeBase64Url(encodedMdoc.trim());
            DataItem document = decodeSingle(cborBytes);
            DataItem issuerSigned = readField(document, "issuerSigned");
            if (issuerSigned == null) {
                issuerSigned = document;
            }
            String docType = findDocType(document, issuerSigned);
            return new OriginalMdoc(docType, findImages(issuerSigned));
        } catch (Exception e) {
            log.debug("Binary mdoc image recovery unavailable: {}", e.getMessage());
            return new OriginalMdoc(null, MdocImages.OriginalImages.empty());
        }
    }

    private static MdocImages.OriginalImages findImages(DataItem issuerSigned) {
        java.util.Map<String, byte[]> portraits = new LinkedHashMap<>();
        java.util.Map<String, byte[]> signatures = new LinkedHashMap<>();
        DataItem nameSpaces = readField(issuerSigned, "nameSpaces");
        if (!(nameSpaces instanceof Map nameSpacesMap)) {
            return new MdocImages.OriginalImages(portraits, signatures);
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
                DataItem issuerSignedItem = decodeIssuerSignedItem(item);
                String elementId = asString(readField(issuerSignedItem, "elementIdentifier"));
                MdocImages.ImageKind kind = MdocImages.ImageKind.forElement(elementId);
                if (kind == null) {
                    continue;
                }
                DataItem value = readField(issuerSignedItem, "elementValue");
                if (value instanceof ByteString byteString) {
                    byte[] bytes = byteString.getBytes();
                    if (kind == MdocImages.ImageKind.PORTRAITS) {
                        portraits.put(namespace, bytes);
                    } else {
                        signatures.put(namespace, bytes);
                    }
                }
            }
        }
        return new MdocImages.OriginalImages(portraits, signatures);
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

    /**
     * IssuerSignedItem entries are often wrapped as CBOR tag 24 over a byte string.
     * In co.nstant.in.cbor the tag is attached to the ByteString via {@link DataItem#hasTag()}.
     */
    private static DataItem decodeIssuerSignedItem(DataItem item) {
        if (item instanceof ByteString byteString
                && item.hasTag()
                && item.getTag() != null
                && item.getTag().getValue() == ENCODED_CBOR_TAG) {
            try {
                return decodeSingle(byteString.getBytes());
            } catch (Exception e) {
                return item;
            }
        }
        return item;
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

    private static byte[] decodeBase64Url(String encoded) {
        String normalized = encoded.replace('-', '+').replace('_', '/');
        int padding = (4 - (normalized.length() % 4)) % 4;
        normalized = normalized + "=".repeat(padding);
        return Base64.getDecoder().decode(normalized);
    }
}
