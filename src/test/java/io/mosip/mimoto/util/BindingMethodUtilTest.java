package io.mosip.mimoto.util;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import io.mosip.mimoto.constant.BindingMethod;
import io.mosip.mimoto.constant.SigningAlgorithm;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECPoint;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class BindingMethodUtilTest {

    private BindingMethodUtil bindingMethodUtil;

    @BeforeEach
    void setUp() {
        if (java.security.Security.getProvider("BC") == null) {
            java.security.Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        }
        bindingMethodUtil = new BindingMethodUtil();
        ReflectionTestUtils.setField(bindingMethodUtil, "bindingMethodsPriorityOrder", "jwk,did:jwk,did:key");
    }

    // --- selectBindingMethod ---

    @Test
    void selectBindingMethodReturnsJwkWhenIssuerSupportsIt() {
        assertEquals(BindingMethod.JWK, bindingMethodUtil.selectBindingMethod(List.of("jwk", "did:jwk")));
    }

    @Test
    void selectBindingMethodReturnsDidJwkWhenJwkNotInIssuerList() {
        assertEquals(BindingMethod.DID_JWK, bindingMethodUtil.selectBindingMethod(List.of("did:jwk", "did:key")));
    }

    @Test
    void selectBindingMethodReturnsDidKeyWhenOnlyDidKeyMatches() {
        assertEquals(BindingMethod.DID_KEY, bindingMethodUtil.selectBindingMethod(List.of("did:key")));
    }

    @Test
    void selectBindingMethodRespectsPriorityOrderNotIssuerOrder() {
        // Issuer lists did:key first, but wallet priority has did:jwk before did:key — must pick did:jwk
        assertEquals(BindingMethod.DID_JWK, bindingMethodUtil.selectBindingMethod(List.of("did:key", "did:jwk")));
    }

    @Test
    void selectBindingMethodFallsBackToDidJwkWhenIssuerListIsNull() {
        assertEquals(BindingMethod.DID_JWK, bindingMethodUtil.selectBindingMethod(null));
    }

    @Test
    void selectBindingMethodFallsBackToDidJwkWhenIssuerListIsEmpty() {
        assertEquals(BindingMethod.DID_JWK, bindingMethodUtil.selectBindingMethod(Collections.emptyList()));
    }

    @Test
    void selectBindingMethodFallsBackToDidJwkWhenNoOverlapWithPriorityList() {
        assertEquals(BindingMethod.DID_JWK,
                bindingMethodUtil.selectBindingMethod(List.of("unknown-method", "another-unsupported")));
    }

    @Test
    void selectBindingMethodFallsBackToDidJwkWhenIssuerOnlyListsMethodNotInWalletPriority() {
        ReflectionTestUtils.setField(bindingMethodUtil, "bindingMethodsPriorityOrder", "did:key");
        assertEquals(BindingMethod.DID_JWK, bindingMethodUtil.selectBindingMethod(List.of("jwk")));
    }

    @Test
    void selectBindingMethodTreatsCoseKeyAsJwk() {
        assertEquals(BindingMethod.JWK, bindingMethodUtil.selectBindingMethod(List.of("cose_key")));
    }

    @Test
    void selectBindingMethodCoseKeyFallsBackToDidJwkWhenJwkNotInWalletPriority() {
        ReflectionTestUtils.setField(bindingMethodUtil, "bindingMethodsPriorityOrder", "did:key");
        assertEquals(BindingMethod.DID_JWK, bindingMethodUtil.selectBindingMethod(List.of("cose_key")));
    }

    @Test
    void selectBindingMethodSkipsUnsupportedMethodAndPicksNextValidMatch() {
        ReflectionTestUtils.setField(bindingMethodUtil, "bindingMethodsPriorityOrder", "cose_key,jwk");
        assertEquals(BindingMethod.JWK, bindingMethodUtil.selectBindingMethod(List.of("cose_key", "jwk")));
    }

    // --- BindingMethod.fromString ---

    @Test
    void fromStringReturnsJwk() {
        assertEquals(BindingMethod.JWK, BindingMethod.fromString("jwk"));
    }

    @Test
    void fromStringReturnsDidJwk() {
        assertEquals(BindingMethod.DID_JWK, BindingMethod.fromString("did:jwk"));
    }

    @Test
    void fromStringReturnsDidKey() {
        assertEquals(BindingMethod.DID_KEY, BindingMethod.fromString("did:key"));
    }

    @Test
    void fromStringIsCaseInsensitive() {
        assertEquals(BindingMethod.JWK, BindingMethod.fromString("JWK"));
        assertEquals(BindingMethod.DID_JWK, BindingMethod.fromString("DID:JWK"));
        assertEquals(BindingMethod.DID_KEY, BindingMethod.fromString("DID:KEY"));
    }

    @Test
    void fromStringThrowsForUnknownValue() {
        assertThrows(IllegalArgumentException.class, () -> BindingMethod.fromString("unknown"));
    }

    // --- encodeDidJwk ---

    @Test
    void encodeDidJwkProducesCorrectFormatForEd25519() throws Exception {
        KeyPair keyPair = SigningKeyUtil.generateKeyPair(SigningAlgorithm.ED25519);
        JWK jwk = SigningKeyUtil.generateJwk(SigningAlgorithm.ED25519, keyPair);

        String result = BindingMethodUtil.encodeDidJwk(jwk);

        assertTrue(result.startsWith("did:jwk:"), "should start with did:jwk:");
        assertTrue(result.endsWith("#0"), "should end with #0");
        // middle part must be base64url (no +, /, =)
        String encoded = result.substring("did:jwk:".length(), result.length() - 2);
        assertFalse(encoded.isEmpty());
        assertFalse(encoded.contains("+"));
        assertFalse(encoded.contains("/"));
        assertFalse(encoded.contains("="));
    }

    // --- encodeDidKey ---

    @Test
    void encodeDidKeyForEd25519EncodesMulticodecAndRawKey() throws Exception {
        KeyPair keyPair = SigningKeyUtil.generateKeyPair(SigningAlgorithm.ED25519);
        JWK jwk = SigningKeyUtil.generateJwk(SigningAlgorithm.ED25519, keyPair);

        String result = BindingMethodUtil.encodeDidKey(jwk, SigningAlgorithm.ED25519);

        byte[] expectedKey = ((OctetKeyPair) jwk).getX().decode();
        assertDidKey(result, new byte[]{(byte) 0xed, 0x01}, expectedKey);
    }

    @Test
    void encodeDidKeyForEs256EncodesMulticodecAndCompressedPoint() throws Exception {
        KeyPair keyPair = SigningKeyUtil.generateKeyPair(SigningAlgorithm.ES256);
        JWK jwk = SigningKeyUtil.generateJwk(SigningAlgorithm.ES256, keyPair);

        String result = BindingMethodUtil.encodeDidKey(jwk, SigningAlgorithm.ES256);

        assertDidKey(result, new byte[]{(byte) 0x80, 0x24}, compressedPoint(keyPair));
    }

    @Test
    void encodeDidKeyForEs256kEncodesMulticodecAndCompressedPoint() throws Exception {
        KeyPair keyPair = SigningKeyUtil.generateKeyPair(SigningAlgorithm.ES256K);
        JWK jwk = SigningKeyUtil.generateJwk(SigningAlgorithm.ES256K, keyPair);

        String result = BindingMethodUtil.encodeDidKey(jwk, SigningAlgorithm.ES256K);

        assertDidKey(result, new byte[]{(byte) 0xe7, 0x01}, compressedPoint(keyPair));
    }

    @Test
    void encodeDidKeyForRs256EncodesMulticodecAndPkcs1Key() throws Exception {
        KeyPair keyPair = SigningKeyUtil.generateKeyPair(SigningAlgorithm.RS256);
        JWK jwk = SigningKeyUtil.generateJwk(SigningAlgorithm.RS256, keyPair);

        String result = BindingMethodUtil.encodeDidKey(jwk, SigningAlgorithm.RS256);

        // SPKI wraps the PKCS#1 RSAPublicKey; did:key must carry only the inner PKCS#1 bytes
        byte[] pkcs1 = SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded())
                .parsePublicKey().getEncoded();
        assertDidKey(result, new byte[]{(byte) 0x85, 0x24}, pkcs1);
    }

    private static void assertDidKey(String result, byte[] expectedMulticodec, byte[] expectedKeyBytes) {
        assertTrue(result.startsWith("did:key:z"), "should start with did:key:z");
        String identifier = result.substring("did:key:".length(), result.indexOf('#'));
        assertEquals("did:key:" + identifier + "#" + identifier, result, "fragment should repeat the identifier");

        byte[] decoded = decodeBase58(identifier.substring(1));
        byte[] expected = new byte[expectedMulticodec.length + expectedKeyBytes.length];
        System.arraycopy(expectedMulticodec, 0, expected, 0, expectedMulticodec.length);
        System.arraycopy(expectedKeyBytes, 0, expected, expectedMulticodec.length, expectedKeyBytes.length);
        assertArrayEquals(expected, decoded, "decoded did:key must be multicodec prefix followed by the public key bytes");
    }

    // SEC1 compressed point derived from the Java key, independent of the JWK path used by the encoder
    private static byte[] compressedPoint(KeyPair keyPair) {
        ECPoint w = ((ECPublicKey) keyPair.getPublic()).getW();
        byte[] x = toFixed(w.getAffineX(), 32);
        byte[] compressed = new byte[33];
        compressed[0] = w.getAffineY().testBit(0) ? (byte) 0x03 : (byte) 0x02;
        System.arraycopy(x, 0, compressed, 1, 32);
        return compressed;
    }

    private static byte[] toFixed(BigInteger value, int length) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[length];
        int copy = Math.min(raw.length, length);
        System.arraycopy(raw, raw.length - copy, out, length - copy, copy);
        return out;
    }

    private static byte[] decodeBase58(String input) {
        String alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        BigInteger value = BigInteger.ZERO;
        for (char c : input.toCharArray()) {
            value = value.multiply(BigInteger.valueOf(58)).add(BigInteger.valueOf(alphabet.indexOf(c)));
        }
        byte[] bytes = value.toByteArray();
        int stripped = (bytes.length > 1 && bytes[0] == 0) ? 1 : 0;
        int leadingZeros = 0;
        while (leadingZeros < input.length() && input.charAt(leadingZeros) == '1') leadingZeros++;
        byte[] out = new byte[leadingZeros + bytes.length - stripped];
        System.arraycopy(bytes, stripped, out, leadingZeros, bytes.length - stripped);
        return out;
    }
}