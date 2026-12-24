package io.inji.testrig.apirig.mimoto.conformance.core.suite;

import org.json.JSONObject;

/**
 * One module of a plan; {@code variant} may be null.
 */
public record ConformancePlanModule(String moduleName, JSONObject variant) {
}
