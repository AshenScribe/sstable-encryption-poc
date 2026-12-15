package org.bench.sstable.encryption;

import javax.crypto.Cipher;
import java.lang.reflect.Field;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.Security;

/**
 * Resolves the default JDK JCE provider and optionally Amazon Corretto Crypto Provider (ACCP)
 * if it is present on the classpath.
 */
public final class CryptoProviders {

    public static final String TRANSFORMATION = "AES/GCM/NoPadding";
    public static final String ACCP_PROVIDER_NAME = "AmazonCorrettoCryptoProvider";
    private static final String ACCP_CLASS =
            "com.amazon.corretto.crypto.provider.AmazonCorrettoCryptoProvider";

    private static final Provider ACCP_PROVIDER = detectAccpProvider();

    private CryptoProviders() {
    }

    private static Provider detectAccpProvider() {
        Provider existing = Security.getProvider(ACCP_PROVIDER_NAME);
        if (existing != null && worksForAesGcm(existing)) {
            return existing;
        }
        try {
            Class<?> clazz = Class.forName(ACCP_CLASS);
            Provider candidate;
            try {
                Field instanceField = clazz.getField("INSTANCE");
                candidate = (Provider) instanceField.get(null);
            } catch (NoSuchFieldException ignored) {
                candidate = (Provider) clazz.getDeclaredConstructor().newInstance();
            }
            if (candidate != null && worksForAesGcm(candidate)) {
                return candidate;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static boolean worksForAesGcm(Provider provider) {
        try {
            Cipher.getInstance(TRANSFORMATION, provider);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    public static boolean isAccpAvailable() {
        return ACCP_PROVIDER != null;
    }

    public static Provider getAccpProvider() {
        return ACCP_PROVIDER;
    }

    public static Cipher newGcmCipher(Provider provider) {
        try {
            return provider == null
                    ? Cipher.getInstance(TRANSFORMATION)
                    : Cipher.getInstance(TRANSFORMATION, provider);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot create Cipher for " + TRANSFORMATION, e);
        }
    }
}