package io.mosip.mimoto.util.mdoc;

import co.nstant.in.cbor.model.Array;
import co.nstant.in.cbor.model.ByteString;
import co.nstant.in.cbor.model.Map;
import co.nstant.in.cbor.model.UnicodeString;
import io.mosip.biometrics.util.CommonUtil;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;

import java.util.Base64;
import java.util.List;

import static io.mosip.mimoto.util.MdocTestData.ISO_NAMESPACE;
import static io.mosip.mimoto.util.MdocTestData.MDL_DOC_TYPE;
import static io.mosip.mimoto.util.MdocTestData.document;
import static io.mosip.mimoto.util.MdocTestData.isoItems;
import static io.mosip.mimoto.util.MdocTestData.item;
import static io.mosip.mimoto.util.MdocTestData.toBase64Url;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mockStatic;

class MdocImagesTest {

    @Test
    void toImageDataUriReturnsEmptyForInvalidInput() {
        assertEquals(MdocImages.EMPTY_IMAGE, MdocImages.toImageDataUri(null));
        assertEquals(MdocImages.EMPTY_IMAGE, MdocImages.toImageDataUri("not-base64!!!"));
        assertEquals(MdocImages.EMPTY_IMAGE, MdocImages.toImageDataUri(List.of(1, 2, 300)));
    }

    @Test
    void toImageDataUriRecognizesJpegBytes() {
        // minimal JPEG SOI + marker bytes
        byte[] jpeg = new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, 0x00, 0x01};
        String uri = MdocImages.toImageDataUri(jpeg);
        assertTrue(uri.startsWith("data:image/jpeg;base64,"));
        assertTrue(uri.contains(Base64.getEncoder().encodeToString(jpeg)));
    }

    @Test
    void toImageDataUriRecognizesPngBytes() {
        byte[] png = new byte[]{(byte) 137, 80, 78, 71, 13, 10, 26, 10, 0, 0};
        String uri = MdocImages.toImageDataUri(png);
        assertTrue(uri.startsWith("data:image/png;base64,"));
    }

    @Test
    void isJpeg2000DetectsJp2SignatureAndCodestream() {
        byte[] jp2 = new byte[]{0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x00};
        byte[] j2k = new byte[]{(byte) 0xFF, 0x4F, (byte) 0xFF, 0x51};
        assertTrue(MdocImages.isJpeg2000(jp2));
        assertTrue(MdocImages.isJpeg2000(j2k));
        assertFalse(MdocImages.isJpeg2000(new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF}));
    }

    @Test
    void toImageDataUriConvertsJpeg2000ToJpegDataUri() {
        byte[] jp2 = new byte[]{0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x00};
        byte[] jpeg = new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, 0x00, 0x01};

        try (MockedStatic<CommonUtil> mocked = mockStatic(CommonUtil.class)) {
            mocked.when(() -> CommonUtil.convertJP2ToJPEGBytes(any())).thenReturn(jpeg);

            String uri = MdocImages.toImageDataUri(jp2);

            assertTrue(uri.startsWith("data:image/jpeg;base64,"));
            assertTrue(uri.contains(Base64.getEncoder().encodeToString(jpeg)));
            mocked.verify(() -> CommonUtil.convertJP2ToJPEGBytes(jp2));
        }
    }

    @Test
    void toImageDataUriReturnsEmptyWhenJpeg2000ConversionFails() {
        byte[] jp2 = new byte[]{0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x00};

        try (MockedStatic<CommonUtil> mocked = mockStatic(CommonUtil.class)) {
            mocked.when(() -> CommonUtil.convertJP2ToJPEGBytes(any()))
                    .thenThrow(new RuntimeException("conversion failed"));

            assertEquals(MdocImages.EMPTY_IMAGE, MdocImages.toImageDataUri(jp2));
        }
    }

    @Test
    void readOriginalMdocSelectsDocumentsArrayForDocTypeAndPortrait() throws Exception {
        byte[] jpeg = new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, 0x00, 0x01};
        Array documents = new Array();
        documents.add(document(MDL_DOC_TYPE, isoItems(
                item(0, "given_name", "Jane"),
                item(1, MdocImages.PORTRAIT_ELEMENT, new ByteString(jpeg))
        )));
        Map deviceResponse = new Map();
        deviceResponse.put(new UnicodeString("version"), new UnicodeString("1.0"));
        deviceResponse.put(new UnicodeString("documents"), documents);

        MdocImages.OriginalMdoc original = MdocImages.readOriginalMdoc(toBase64Url(deviceResponse));

        assertEquals(MDL_DOC_TYPE, original.docType());
        assertArrayEquals(jpeg, original.images().portraits().get(ISO_NAMESPACE));
    }

    @Test
    void readOriginalMdocStillSupportsRootLevelCredential() throws Exception {
        String encoded = toBase64Url(document(MDL_DOC_TYPE, isoItems(item(0, "given_name", "Jane"))));

        MdocImages.OriginalMdoc original = MdocImages.readOriginalMdoc(encoded);

        assertEquals(MDL_DOC_TYPE, original.docType());
        assertTrue(original.images().portraits().isEmpty());
    }
}
