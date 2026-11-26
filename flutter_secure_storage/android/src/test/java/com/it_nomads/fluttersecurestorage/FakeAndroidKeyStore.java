package com.it_nomads.fluttersecurestorage;

import android.security.keystore.KeyGenParameterSpec;

import java.io.InputStream;
import java.io.OutputStream;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyPairGeneratorSpi;
import java.security.KeyStoreSpi;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.CipherSpi;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGenerator;
import javax.crypto.KeyGeneratorSpi;
import javax.crypto.SecretKey;
import javax.crypto.ShortBufferException;

/**
 * A minimal in-memory stand-in for the {@code AndroidKeyStore} JCA providers, so the
 * plugin's real key/storage cipher classes can run under Robolectric (which ships no
 * Android Keystore). Keys are ordinary software keys; user-authentication
 * requirements on the {@link KeyGenParameterSpec} are ignored.
 * <p>
 * Test-only. Not a security component.
 */
final class FakeAndroidKeyStore {

    private static final String KEYSTORE_PROVIDER = "AndroidKeyStore";
    private static final String CIPHER_PROVIDER = "AndroidKeyStoreBCWorkaround";

    private static final Map<String, Key> KEYS = new ConcurrentHashMap<>();
    private static final Map<String, Certificate> CERTIFICATES = new ConcurrentHashMap<>();

    private FakeAndroidKeyStore() {
    }

    /** Registers the fake providers and wipes any keys left by a previous test. */
    static void install() {
        reset();
        Security.removeProvider(KEYSTORE_PROVIDER);
        Security.removeProvider(CIPHER_PROVIDER);
        Security.addProvider(new KeyStoreProvider());
        Security.addProvider(new CipherProvider());
    }

    /** Removes the fake providers so other tests see no AndroidKeyStore, as before. */
    static void uninstall() {
        reset();
        Security.removeProvider(KEYSTORE_PROVIDER);
        Security.removeProvider(CIPHER_PROVIDER);
    }

    static void reset() {
        KEYS.clear();
        CERTIFICATES.clear();
    }

    public static final class KeyStoreProvider extends Provider {
        public KeyStoreProvider() {
            super(KEYSTORE_PROVIDER, 1.0, "In-memory fake AndroidKeyStore (tests only)");
            put("KeyStore.AndroidKeyStore", FakeKeyStoreSpi.class.getName());
            put("KeyGenerator.AES", FakeAesKeyGenerator.class.getName());
            put("KeyPairGenerator.RSA", FakeRsaKeyPairGenerator.class.getName());
        }
    }

    public static final class CipherProvider extends Provider {
        public CipherProvider() {
            super(CIPHER_PROVIDER, 1.0, "Delegating RSA OAEP cipher (tests only)");
            put("Cipher.RSA/ECB/OAEPPadding", DelegatingRsaCipher.class.getName());
        }
    }

    public static final class FakeKeyStoreSpi extends KeyStoreSpi {
        @Override
        public Key engineGetKey(String alias, char[] password) {
            return KEYS.get(alias);
        }

        @Override
        public Certificate[] engineGetCertificateChain(String alias) {
            Certificate cert = CERTIFICATES.get(alias);
            return cert == null ? null : new Certificate[]{cert};
        }

        @Override
        public Certificate engineGetCertificate(String alias) {
            return CERTIFICATES.get(alias);
        }

        @Override
        public Date engineGetCreationDate(String alias) {
            return KEYS.containsKey(alias) ? new Date() : null;
        }

        @Override
        public void engineSetKeyEntry(String alias, Key key, char[] password, Certificate[] chain) {
            KEYS.put(alias, key);
        }

        @Override
        public void engineSetKeyEntry(String alias, byte[] key, Certificate[] chain) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void engineSetCertificateEntry(String alias, Certificate cert) {
            CERTIFICATES.put(alias, cert);
        }

        @Override
        public void engineDeleteEntry(String alias) {
            KEYS.remove(alias);
            CERTIFICATES.remove(alias);
        }

        @Override
        public Enumeration<String> engineAliases() {
            return Collections.enumeration(KEYS.keySet());
        }

        @Override
        public boolean engineContainsAlias(String alias) {
            return KEYS.containsKey(alias);
        }

        @Override
        public int engineSize() {
            return KEYS.size();
        }

        @Override
        public boolean engineIsKeyEntry(String alias) {
            return KEYS.containsKey(alias);
        }

        @Override
        public boolean engineIsCertificateEntry(String alias) {
            return CERTIFICATES.containsKey(alias);
        }

        @Override
        public String engineGetCertificateAlias(Certificate cert) {
            return null;
        }

        @Override
        public void engineStore(OutputStream stream, char[] password) {
        }

        @Override
        public void engineLoad(InputStream stream, char[] password) {
        }
    }

    public static final class FakeAesKeyGenerator extends KeyGeneratorSpi {
        private String alias;

        @Override
        protected void engineInit(SecureRandom random) {
            throw new UnsupportedOperationException("A KeyGenParameterSpec is required");
        }

        @Override
        protected void engineInit(AlgorithmParameterSpec params, SecureRandom random)
                throws InvalidAlgorithmParameterException {
            if (!(params instanceof KeyGenParameterSpec)) {
                throw new InvalidAlgorithmParameterException("Expected a KeyGenParameterSpec");
            }
            alias = ((KeyGenParameterSpec) params).getKeystoreAlias();
        }

        @Override
        protected void engineInit(int keysize, SecureRandom random) {
            throw new UnsupportedOperationException("A KeyGenParameterSpec is required");
        }

        @Override
        protected SecretKey engineGenerateKey() {
            try {
                KeyGenerator generator = KeyGenerator.getInstance("AES");
                generator.init(256);
                SecretKey key = generator.generateKey();
                KEYS.put(alias, key);
                return key;
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    public static final class FakeRsaKeyPairGenerator extends KeyPairGeneratorSpi {
        private String alias;

        @Override
        public void initialize(int keysize, SecureRandom random) {
            throw new UnsupportedOperationException("A KeyGenParameterSpec is required");
        }

        @Override
        public void initialize(AlgorithmParameterSpec params, SecureRandom random)
                throws InvalidAlgorithmParameterException {
            if (!(params instanceof KeyGenParameterSpec)) {
                throw new InvalidAlgorithmParameterException("Expected a KeyGenParameterSpec");
            }
            alias = ((KeyGenParameterSpec) params).getKeystoreAlias();
        }

        @Override
        public KeyPair generateKeyPair() {
            try {
                KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
                generator.initialize(2048);
                KeyPair pair = generator.generateKeyPair();
                KEYS.put(alias, pair.getPrivate());
                CERTIFICATES.put(alias, new PublicKeyOnlyCertificate(pair.getPublic()));
                return pair;
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    private static final class PublicKeyOnlyCertificate extends Certificate {
        private final PublicKey publicKey;

        PublicKeyOnlyCertificate(PublicKey publicKey) {
            super("X.509");
            this.publicKey = publicKey;
        }

        @Override
        public byte[] getEncoded() {
            return publicKey.getEncoded();
        }

        @Override
        public void verify(PublicKey key) {
        }

        @Override
        public void verify(PublicKey key, String sigProvider) {
        }

        @Override
        public String toString() {
            return "PublicKeyOnlyCertificate";
        }

        @Override
        public PublicKey getPublicKey() {
            return publicKey;
        }
    }

    /** Routes the plugin's provider-pinned RSA OAEP lookup to the platform cipher. */
    public static final class DelegatingRsaCipher extends CipherSpi {
        private final Cipher delegate;

        public DelegatingRsaCipher() throws Exception {
            delegate = Cipher.getInstance("RSA/ECB/OAEPPadding");
        }

        @Override
        protected void engineSetMode(String mode) {
        }

        @Override
        protected void engineSetPadding(String padding) {
        }

        @Override
        protected int engineGetBlockSize() {
            return delegate.getBlockSize();
        }

        @Override
        protected int engineGetOutputSize(int inputLen) {
            return delegate.getOutputSize(inputLen);
        }

        @Override
        protected byte[] engineGetIV() {
            return delegate.getIV();
        }

        @Override
        protected AlgorithmParameters engineGetParameters() {
            return delegate.getParameters();
        }

        @Override
        protected void engineInit(int opmode, Key key, SecureRandom random) throws InvalidKeyException {
            delegate.init(opmode, key, random);
        }

        @Override
        protected void engineInit(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            delegate.init(opmode, key, params, random);
        }

        @Override
        protected void engineInit(int opmode, Key key, AlgorithmParameters params, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            delegate.init(opmode, key, params, random);
        }

        @Override
        protected byte[] engineUpdate(byte[] input, int inputOffset, int inputLen) {
            return delegate.update(input, inputOffset, inputLen);
        }

        @Override
        protected int engineUpdate(byte[] input, int inputOffset, int inputLen, byte[] output, int outputOffset)
                throws ShortBufferException {
            return delegate.update(input, inputOffset, inputLen, output, outputOffset);
        }

        @Override
        protected byte[] engineDoFinal(byte[] input, int inputOffset, int inputLen)
                throws IllegalBlockSizeException, BadPaddingException {
            return delegate.doFinal(input, inputOffset, inputLen);
        }

        @Override
        protected int engineDoFinal(byte[] input, int inputOffset, int inputLen, byte[] output, int outputOffset)
                throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
            return delegate.doFinal(input, inputOffset, inputLen, output, outputOffset);
        }

        @Override
        protected byte[] engineWrap(Key key) throws IllegalBlockSizeException, InvalidKeyException {
            return delegate.wrap(key);
        }

        @Override
        protected Key engineUnwrap(byte[] wrappedKey, String wrappedKeyAlgorithm, int wrappedKeyType)
                throws InvalidKeyException, NoSuchAlgorithmException {
            return delegate.unwrap(wrappedKey, wrappedKeyAlgorithm, wrappedKeyType);
        }
    }
}
