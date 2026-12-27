package com.jadaptive.commandintelligence.sdk.internal;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Minimal ES256 DPoP proof signer. This class intentionally does not retain tokens.
 */
public final class DpopSigner {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Base64.Encoder BASE64 = Base64.getUrlEncoder().withoutPadding();
    private static final int COORDINATE_BYTES = 32;

    private final ECPrivateKey privateKey;
    private final ECPublicKey publicKey;
    private final String keyId;

    private DpopSigner(ECPrivateKey privateKey, ECPublicKey publicKey, String keyId) {
        this.privateKey = privateKey;
        this.publicKey = publicKey;
        this.keyId = keyId;
    }

    public static DpopSigner generate() throws GeneralSecurityException {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = generator.generateKeyPair();
        return new DpopSigner((ECPrivateKey) pair.getPrivate(), (ECPublicKey) pair.getPublic(),
                UUID.randomUUID().toString());
    }

    public static DpopSigner fromPrivateKeyJwk(String jwk) throws GeneralSecurityException {
        Objects.requireNonNull(jwk, "jwk");
        try {
            JsonNode node = JSON.readTree(jwk);
            if (!"EC".equals(text(node, "kty")) || !"P-256".equals(text(node, "crv"))) {
                throw new GeneralSecurityException("Unsupported DPoP key");
            }
            ECPoint publicPoint = new ECPoint(unsigned(text(node, "x")), unsigned(text(node, "y")));
            var privateScalar = unsigned(text(node, "d"));
            KeyFactory factory = KeyFactory.getInstance("EC");
            ECParameterSpec parameters = p256Parameters();
            var publicSpec = new ECPublicKeySpec(publicPoint, parameters);
            ECPrivateKeySpec privateSpec = new ECPrivateKeySpec(privateScalar, parameters);
            String keyId = node.path("kid").asString(UUID.randomUUID().toString());
            return new DpopSigner((ECPrivateKey) factory.generatePrivate(privateSpec),
                    (ECPublicKey) factory.generatePublic(publicSpec), keyId);
        } catch (Exception e) {
            if (e instanceof GeneralSecurityException security) {
                throw security;
            }
            throw new GeneralSecurityException("Invalid DPoP private key", e);
        }
    }

    private static ECParameterSpec p256Parameters()
            throws GeneralSecurityException {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        return parameters.getParameterSpec(ECParameterSpec.class);
    }

    public String toPrivateKeyJwkJson() {
        var jwk = new LinkedHashMap<String, Object>(publicJwk());
        jwk.put("d", encode(unsigned(privateKey.getS(), COORDINATE_BYTES)));
        try {
            return JSON.writeValueAsString(jwk);
        } catch (Exception e) {
            throw new IllegalStateException("Could not encode DPoP key", e);
        }
    }

    public String createProof(String method, URI target, String accessToken)
            throws GeneralSecurityException {
        var header = new LinkedHashMap<String, Object>();
        header.put("typ", "dpop+jwt");
        header.put("alg", "ES256");
        header.put("jwk", publicJwk());

        var claims = new LinkedHashMap<String, Object>();
        claims.put("jti", UUID.randomUUID().toString());
        claims.put("htm", method.toUpperCase());
        claims.put("htu", targetWithoutQuery(target));
        claims.put("iat", Instant.now().getEpochSecond());
        if (accessToken != null) {
            claims.put("ath", BASE64.encodeToString(
                    MessageDigest.getInstance("SHA-256")
                            .digest(accessToken.getBytes(StandardCharsets.US_ASCII))));
        }

        String encodedHeader = encode(json(header));
        String encodedClaims = encode(json(claims));
        String signingInput = encodedHeader + "." + encodedClaims;
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(privateKey);
        signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + encode(derToJose(signature.sign(), COORDINATE_BYTES));
    }

    private Map<String, Object> publicJwk() {
        var point = publicKey.getW();
        var jwk = new LinkedHashMap<String, Object>();
        jwk.put("kty", "EC");
        jwk.put("crv", "P-256");
        jwk.put("x", encode(unsigned(point.getAffineX(), COORDINATE_BYTES)));
        jwk.put("y", encode(unsigned(point.getAffineY(), COORDINATE_BYTES)));
        jwk.put("kid", keyId);
        return jwk;
    }

    private static String targetWithoutQuery(URI target) {
        return new StringBuilder(target.getScheme()).append("://").append(target.getRawAuthority())
                .append(target.getRawPath() == null || target.getRawPath().isEmpty()
                        ? "/" : target.getRawPath())
                .toString();
    }

    private static byte[] derToJose(byte[] der, int bytesPerCoordinate)
            throws GeneralSecurityException {
        int sequenceOffset = 2;
        if ((der[0] & 0xff) != 0x30) {
            throw new GeneralSecurityException("Invalid ECDSA signature");
        }
        if ((der[1] & 0x80) != 0) {
            int lengthBytes = der[1] & 0x7f;
            sequenceOffset += lengthBytes;
        }
        byte[] r = readDerInteger(der, sequenceOffset);
        sequenceOffset += 2 + (der[sequenceOffset + 1] & 0xff);
        byte[] s = readDerInteger(der, sequenceOffset);
        byte[] jose = new byte[bytesPerCoordinate * 2];
        copyToTail(jose, r, 0, bytesPerCoordinate);
        copyToTail(jose, s, bytesPerCoordinate, bytesPerCoordinate);
        return jose;
    }

    private static byte[] readDerInteger(byte[] der, int offset) throws GeneralSecurityException {
        if (offset + 1 >= der.length || (der[offset] & 0xff) != 0x02) {
            throw new GeneralSecurityException("Invalid ECDSA signature");
        }
        int length = der[offset + 1] & 0xff;
        if (length == 0 || offset + 2 + length > der.length) {
            throw new GeneralSecurityException("Invalid ECDSA signature");
        }
        byte[] value = new byte[length];
        System.arraycopy(der, offset + 2, value, 0, length);
        return value;
    }

    private static void copyToTail(byte[] target, byte[] value, int targetOffset, int size)
            throws GeneralSecurityException {
        byte[] trimmed = trim(value, size);
        System.arraycopy(trimmed, 0, target, targetOffset + size - trimmed.length, trimmed.length);
    }

    private static byte[] trim(byte[] value, int maximum) throws GeneralSecurityException {
        int start = value.length > 1 && value[0] == 0 ? 1 : 0;
        if (value.length - start > maximum) {
            throw new GeneralSecurityException("ECDSA signature is too long");
        }
        byte[] trimmed = new byte[value.length - start];
        System.arraycopy(value, start, trimmed, 0, trimmed.length);
        return trimmed;
    }

    private static byte[] unsigned(java.math.BigInteger value, int size) {
        byte[] bytes = value.toByteArray();
        if (bytes.length == size) {
            return bytes;
        }
        if (bytes.length == size + 1 && bytes[0] == 0) {
            byte[] unsigned = new byte[size];
            System.arraycopy(bytes, 1, unsigned, 0, size);
            return unsigned;
        }
        byte[] padded = new byte[size];
        System.arraycopy(bytes, 0, padded, size - bytes.length, bytes.length);
        return padded;
    }

    private static java.math.BigInteger unsigned(String encoded) {
        byte[] bytes = Base64.getUrlDecoder().decode(encoded);
        return new java.math.BigInteger(1, bytes);
    }

    private static byte[] json(Map<String, Object> value) {
        try {
            return JSON.writeValueAsBytes(value);
        } catch (Exception e) {
            throw new IllegalStateException("Could not encode DPoP proof", e);
        }
    }

    private static String encode(byte[] bytes) {
        return BASE64.encodeToString(bytes);
    }

    private static String text(JsonNode node, String field) {
        return node.path(field).asString("");
    }
}
