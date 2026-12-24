package io.inji.testrig.apirig.mimoto.conformance.core.config;

import java.util.Arrays;
import java.util.List;

import io.inji.testrig.apirig.mimoto.utils.MimotoConfigManager;

/**
 * The {@code conformance.*} keys of config/mimoto.properties. Plan details live in each plan's
 * plan.yml.
 */
public final class ConformanceConfig {
	private static final int DEFAULT_MODULE_TIMEOUT_SECONDS = 240;

	private ConformanceConfig() {
	}

	/**
	 * Returns conformance.baseUrl. Throws IllegalStateException if it is not set.
	 */
	public static String suiteBaseUrl() {
		String url = MimotoConfigManager.getDefinedProperty("conformance.baseUrl");
		if (url == null) {
			throw new IllegalStateException("'conformance.baseUrl' is not set in config/mimoto.properties");
		}
		return url;
	}

	/**
	 * Null when the suite runs without login.
	 */
	public static String suiteApiToken() {
		return MimotoConfigManager.getDefinedProperty("conformance.apiToken");
	}

	/**
	 * True only when conformance.allowUntrustedTls is "true"; default false, so certificates are verified.
	 */
	public static boolean allowUntrustedTls() {
		String value = MimotoConfigManager.getDefinedProperty("conformance.allowUntrustedTls");
		return value != null && Boolean.parseBoolean(value.trim());
	}

	/**
	 * Returns the per-module timeout in seconds, or the default when not configured.
	 */
	public static int moduleTimeoutSeconds() {
		String timeout = MimotoConfigManager.getDefinedProperty("conformance.moduleTimeoutSeconds");
		return timeout != null ? Integer.parseInt(timeout.trim()) : DEFAULT_MODULE_TIMEOUT_SECONDS;
	}

	/**
	 * Plan keys to run, e.g. oid4vp/wallet/VP1FinalWalletMdoc; empty means every plan.
	 */
	public static List<String> plansToRun() {
		return commaSeparated("conformance.plans");
	}

	/**
	 * Suite module names to run; empty means every module of the plan.
	 */
	public static List<String> modulesToRun() {
		return commaSeparated("conformance.modules");
	}

	private static List<String> commaSeparated(String key) {
		String value = MimotoConfigManager.getDefinedProperty(key);
		if (value == null) {
			return List.of();
		}
		return Arrays.stream(value.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
	}
}
