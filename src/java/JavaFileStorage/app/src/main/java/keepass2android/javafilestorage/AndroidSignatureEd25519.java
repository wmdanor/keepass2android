/*
 * This file is part of Keepass2Android, Copyright 2026 Keepass2Android Modern UI Contributors.
 *
 *   Keepass2Android is free software: you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation, either version 3 of the License, or
 *   (at your option) any later version.
 *
 *   Keepass2Android is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.
 */

package keepass2android.javafilestorage;

import com.jcraft.jsch.Buffer;
import com.jcraft.jsch.SignatureEdDSA;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * Android-compatible JSch {@link SignatureEdDSA} implementation for Ed25519.
 *
 * <p>JSch 2.x ships {@code com.jcraft.jsch.jce.SignatureEd25519} as a Multi-Release JAR entry
 * under {@code META-INF/versions/15/}, while the base class throws
 * {@code UnsupportedOperationException("SignatureEd25519 requires Java15+.")}. Android D8/R8
 * dexes the base class, breaking all {@code ssh-ed25519} keys on Android. This class uses
 * standard RFC 8410 PKCS#8 / X.509 DER wrappers with Android Conscrypt's native {@code Ed25519}
 * JCA provider (API 33+) and OpenJDK 15+ without requiring {@code EdECPrivateKeySpec}.
 */
@SuppressWarnings("unused") // Instantiated reflectively by JSch via session/JSch config
public final class AndroidSignatureEd25519 implements SignatureEdDSA {
    private static final String SSH_ALGO_NAME = "ssh-ed25519";
    private static final int KEY_LEN = 32;

    // RFC 8410 ASN.1 DER prefix for Ed25519 PKCS#8 private key (16 bytes + 32-byte raw seed)
    private static final byte[] PKCS8_PREFIX = new byte[] {
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
            0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20
    };

    // RFC 8410 ASN.1 DER prefix for Ed25519 X.509 SubjectPublicKeyInfo (12 bytes + 32-byte raw pubkey)
    private static final byte[] X509_PREFIX = new byte[] {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
            0x70, 0x03, 0x21, 0x00
    };

    private Signature signature;
    private KeyFactory keyFactory;

    @Override
    public void init() throws Exception {
        signature = Signature.getInstance("Ed25519");
        keyFactory = KeyFactory.getInstance("Ed25519");
    }

    @Override
    public void setPubKey(byte[] y_arr) throws Exception {
        if (y_arr == null || y_arr.length != KEY_LEN) {
            throw new IllegalArgumentException("Invalid Ed25519 public key length");
        }
        byte[] x509 = new byte[X509_PREFIX.length + KEY_LEN];
        System.arraycopy(X509_PREFIX, 0, x509, 0, X509_PREFIX.length);
        System.arraycopy(y_arr, 0, x509, X509_PREFIX.length, KEY_LEN);
        PublicKey pubKey = keyFactory.generatePublic(new X509EncodedKeySpec(x509));
        signature.initVerify(pubKey);
    }

    @Override
    public void setPrvKey(byte[] bytes) throws Exception {
        if (bytes == null || bytes.length < KEY_LEN) {
            throw new IllegalArgumentException("Invalid Ed25519 private key length");
        }
        byte[] pkcs8 = new byte[PKCS8_PREFIX.length + KEY_LEN];
        try {
            System.arraycopy(PKCS8_PREFIX, 0, pkcs8, 0, PKCS8_PREFIX.length);
            System.arraycopy(bytes, 0, pkcs8, PKCS8_PREFIX.length, KEY_LEN);
            PrivateKey prvKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            signature.initSign(prvKey);
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
        }
    }

    @Override
    public void update(byte[] foo) throws Exception {
        signature.update(foo);
    }

    @Override
    public byte[] sign() throws Exception {
        return signature.sign();
    }

    @Override
    public boolean verify(byte[] sig) throws Exception {
        if (sig == null) {
            return false;
        }
        byte[] rawSig = sig;
        if (sig.length > 64) {
            Buffer buf = new Buffer(sig);
            String algo = new String(buf.getString(), StandardCharsets.UTF_8);
            if (SSH_ALGO_NAME.equals(algo)) {
                int len = buf.getInt();
                int offset = buf.getOffSet();
                if (len > 0 && offset + len <= sig.length) {
                    rawSig = new byte[len];
                    System.arraycopy(sig, offset, rawSig, 0, len);
                }
            }
        }
        return signature.verify(rawSig);
    }
}
