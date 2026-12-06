package io.mosip.mimoto.util.mdoc;

import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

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
}
