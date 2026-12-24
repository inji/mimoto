package io.inji.testrig.apirig.mimoto.conformance.core.config;

import org.json.JSONObject;

/**
 * One named variant of a plan: a selection of suite options plus optional configuration overrides.
 * The plan's driver checks the values (see Oid4vpWalletDriver.validate).
 */
public record ConformanceVariant(String name, String selectionJson, String configOverridesJson) {

	/**
	 * Returns the plan's suite configuration template, as JSON, with this variant's overrides merged
	 * in. Overrides replace values at the same key, and merge nested objects key by key.
	 */
	public String configuration(String template) {
		JSONObject config = new JSONObject(template);
		if (configOverridesJson != null) {
			merge(config, new JSONObject(configOverridesJson));
		}
		return config.toString();
	}

	private static void merge(JSONObject target, JSONObject changes) {
		for (String key : changes.keySet()) {
			Object value = changes.get(key);
			if (value instanceof JSONObject nested && target.opt(key) instanceof JSONObject existing) {
				merge(existing, nested);
			} else {
				target.put(key, value);
			}
		}
	}
}
