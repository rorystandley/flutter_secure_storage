package com.it_nomads.fluttersecurestorage;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;
import static org.robolectric.Shadows.shadowOf;

import android.app.KeyguardManager;
import android.content.Context;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.CancellationSignal;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;
import org.robolectric.annotation.Implementation;
import org.robolectric.annotation.Implements;
import org.robolectric.shadow.api.Shadow;
import org.robolectric.shadows.ShadowBiometricManager;
import org.robolectric.util.ReflectionHelpers;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Cipher-lifecycle tests for {@code requireBiometricsPerOperation: true}.
 * <p>
 * Every read/write must authenticate afresh, including in the process that first
 * initialises a namespace (fresh install, or an existing namespace whose key algorithm
 * changed). Both cases run a cipher migration during {@code initialize}, and the
 * migrated cipher must not be left cached in memory.
 * <p>
 * The real plugin classes run against {@link FakeAndroidKeyStore}; the only fake in the
 * authentication path is {@link CountingBiometricPrompt}, which approves immediately and
 * counts how often the prompt would have been shown.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34, shadows = {
        RequireBiometricsPerOperationTest.CountingBiometricPrompt.class,
        RequireBiometricsPerOperationTest.StubBuilder.class
})
public class RequireBiometricsPerOperationTest {

    private static final String KEY = "k";
    private static final String VALUE = "v";
    private static final String BIOMETRIC_KEY_CIPHER = "AES_GCM_NoPadding";

    private Context context;

    @Implements(BiometricPrompt.class)
    public static class CountingBiometricPrompt {
        static final AtomicInteger PROMPTS = new AtomicInteger();

        @Implementation
        protected void authenticate(BiometricPrompt.CryptoObject crypto, CancellationSignal signal,
                                    Executor executor, BiometricPrompt.AuthenticationCallback callback) {
            PROMPTS.incrementAndGet();
            BiometricPrompt.AuthenticationResult result =
                    Shadow.newInstanceOf(BiometricPrompt.AuthenticationResult.class);
            ReflectionHelpers.setField(result, "mCryptoObject", crypto);
            callback.onAuthenticationSucceeded(result);
        }
    }

    @Implements(BiometricPrompt.Builder.class)
    public static class StubBuilder {
        @Implementation
        protected BiometricPrompt build() {
            return Shadow.newInstanceOf(BiometricPrompt.class);
        }
    }

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        FakeAndroidKeyStore.install();
        CountingBiometricPrompt.PROMPTS.set(0);

        shadowOf(context.getSystemService(KeyguardManager.class)).setIsDeviceSecure(true);
        ShadowBiometricManager biometricManager =
                (ShadowBiometricManager) Shadow.extract(context.getSystemService(BiometricManager.class));
        biometricManager.setCanAuthenticate(true);
    }

    @After
    public void tearDown() {
        FakeAndroidKeyStore.uninstall();
    }

    // --- (a) fresh namespace, first process -------------------------------------------

    @Test
    public void freshNamespace_everyOperationAuthenticates() throws Exception {
        assertEveryOperationAuthenticatesOnFreshNamespace(false);
    }

    @Test
    public void freshNamespace_withBackup_everyOperationAuthenticates() throws Exception {
        assertEveryOperationAuthenticatesOnFreshNamespace(true);
    }

    private void assertEveryOperationAuthenticatesOnFreshNamespace(boolean migrateWithBackup) throws Exception {
        FlutterSecureStorage storage = initialize(biometricConfig(true, migrateWithBackup));

        assertEquals("write must authenticate", 1, promptsDuring(() -> write(storage, KEY, VALUE)));
        assertEquals("read must authenticate", 1, promptsDuring(() -> assertEquals(VALUE, read(storage, KEY))));
        assertEquals("second read must authenticate", 1,
                promptsDuring(() -> assertEquals(VALUE, read(storage, KEY))));
        assertEquals("readAll must authenticate", 1, promptsDuring(() -> readAll(storage)));
    }

    // --- (b) existing namespace, key algorithm changed --------------------------------

    @Test
    public void changedAlgorithm_everyOperationAuthenticates() throws Exception {
        assertEveryOperationAuthenticatesAfterAlgorithmChange(false);
    }

    @Test
    public void changedAlgorithm_withBackup_everyOperationAuthenticates() throws Exception {
        assertEveryOperationAuthenticatesAfterAlgorithmChange(true);
    }

    private void assertEveryOperationAuthenticatesAfterAlgorithmChange(boolean migrateWithBackup) throws Exception {
        // An existing, non-biometric (RSA-wrapped) namespace holding data.
        FlutterSecureStorage legacy = initialize(new FlutterSecureStorageConfig(new HashMap<>()));
        write(legacy, KEY, VALUE);
        assertEquals("non-biometric storage must not prompt", 0, CountingBiometricPrompt.PROMPTS.get());

        // New process: same namespace, now biometric + per-operation.
        FlutterSecureStorage storage = initialize(biometricConfig(true, migrateWithBackup));

        assertEquals("migrated value must survive", VALUE, read(storage, KEY));
        assertEquals("read must authenticate", 1, promptsDuring(() -> assertEquals(VALUE, read(storage, KEY))));
        assertEquals("write must authenticate", 1, promptsDuring(() -> write(storage, KEY, "v2")));
        assertEquals("read must authenticate", 1, promptsDuring(() -> assertEquals("v2", read(storage, KEY))));
    }

    // --- controls ---------------------------------------------------------------------

    /** Later processes never migrate, so they already behave correctly. */
    @Test
    public void secondProcess_afterMigration_everyOperationAuthenticates() throws Exception {
        FlutterSecureStorage first = initialize(biometricConfig(true, false));
        write(first, KEY, VALUE);

        FlutterSecureStorage second = initialize(biometricConfig(true, false));
        assertEquals(1, promptsDuring(() -> assertEquals(VALUE, read(second, KEY))));
        assertEquals(1, promptsDuring(() -> assertEquals(VALUE, read(second, KEY))));
    }

    /**
     * With the flag off, the cipher is authenticated at most once per process and then cached
     * (unchanged behaviour): operations after the first never prompt again.
     */
    @Test
    public void flagOff_cipherIsCachedAfterFirstUse() throws Exception {
        FlutterSecureStorage storage = initialize(biometricConfig(false, false));

        write(storage, KEY, VALUE);
        assertEquals(0, promptsDuring(() -> assertEquals(VALUE, read(storage, KEY))));
        assertEquals(0, promptsDuring(() -> assertEquals(VALUE, read(storage, KEY))));
    }

    // --- helpers ----------------------------------------------------------------------

    private FlutterSecureStorageConfig biometricConfig(boolean perOperation, boolean migrateWithBackup) {
        Map<String, Object> options = new HashMap<>();
        options.put(FlutterSecureStorageConfig.PREF_OPTION_KEY_CIPHER_ALGORITHM, BIOMETRIC_KEY_CIPHER);
        options.put(FlutterSecureStorageConfig.PREF_OPTION_ENFORCE_BIOMETRICS, "true");
        options.put(FlutterSecureStorageConfig.PREF_OPTION_REQUIRE_BIOMETRICS_PER_OPERATION,
                String.valueOf(perOperation));
        options.put(FlutterSecureStorageConfig.PREF_OPTION_MIGRATE_WITH_BACKUP, String.valueOf(migrateWithBackup));
        return new FlutterSecureStorageConfig(options);
    }

    private FlutterSecureStorage initialize(FlutterSecureStorageConfig config) throws Exception {
        FlutterSecureStorage storage = new FlutterSecureStorage(context);
        Result<Void> result = new Result<>();
        storage.initialize(config, result);
        result.get();
        return storage;
    }

    private void write(FlutterSecureStorage storage, String key, String value) throws Exception {
        Result<Void> result = new Result<>();
        storage.write(storage.addPrefixToKey(key), value, result);
        result.get();
    }

    private String read(FlutterSecureStorage storage, String key) throws Exception {
        Result<String> result = new Result<>();
        storage.read(storage.addPrefixToKey(key), result);
        return result.get();
    }

    private Map<String, String> readAll(FlutterSecureStorage storage) throws Exception {
        Result<Map<String, String>> result = new Result<>();
        storage.readAll(result);
        return result.get();
    }

    private int promptsDuring(ThrowingRunnable action) throws Exception {
        int before = CountingBiometricPrompt.PROMPTS.get();
        action.run();
        return CountingBiometricPrompt.PROMPTS.get() - before;
    }

    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    /** Captures a callback outcome; every call in these tests completes synchronously. */
    private static final class Result<T> implements SecurePreferencesCallback<T> {
        private final AtomicReference<T> value = new AtomicReference<>();
        private final AtomicReference<Exception> error = new AtomicReference<>();
        private volatile boolean done;

        @Override
        public void onSuccess(T result) {
            value.set(result);
            done = true;
        }

        @Override
        public void onError(Exception e) {
            error.set(e);
            done = true;
        }

        T get() throws Exception {
            if (!done) {
                fail("callback was not invoked synchronously");
            }
            if (error.get() != null) {
                throw error.get();
            }
            return value.get();
        }
    }
}
